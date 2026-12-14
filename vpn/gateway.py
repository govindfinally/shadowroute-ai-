"""Authenticated Local Scoped Gateway (SOCKS5 + HTTP CONNECT) & Fail-Closed Kill Switch (Phase 3).

Binds strictly to `127.0.0.1` and auto-detects:
  - SOCKS5 (RFC 1928 + RFC 1929 Username/Password auth: username=lease_id, password=auth_token)
  - HTTP CONNECT (`Proxy-Authorization: Basic base64(lease_id:auth_token)`)

Security guarantees:
  1. NO anonymous/unauthenticated connections are ever permitted.
  2. Every connection is verified against `LeaseManager.authorize(lease_id, token, host, port)`.
  3. Fail-Closed Kill Switch: if `kill_switch_engaged` is True, or if the encrypted VPN Exit
     Node is unreachable/fails handshake, traffic is HARD-BLOCKED — it NEVER falls back to
     the host machine's direct internet connection.
"""

from __future__ import annotations

import asyncio
import base64
import json
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass

from vpn.crypto import KeyPair
from vpn.lease import (
    LeaseAuthError,
    LeaseError,
    LeaseExpiredError,
    LeaseManager,
    LeaseScopeError,
    MicroTunnelLease,
)
from vpn.protocol import MessageType
from vpn.tunnel import VPNClient

SOCKS5_VER = 0x05
SOCKS5_AUTH_USERPASS = 0x02
SOCKS5_AUTH_NO_ACCEPTABLE = 0xFF
SOCKS5_CMD_CONNECT = 0x01
SOCKS5_ATYP_IPV4 = 0x01
SOCKS5_ATYP_DOMAIN = 0x03
SOCKS5_ATYP_IPV6 = 0x04

SOCKS5_REP_SUCCEEDED = 0x00
SOCKS5_REP_GENERAL_FAILURE = 0x01
SOCKS5_REP_NOT_ALLOWED = 0x02
SOCKS5_REP_UNREACHABLE = 0x04
SOCKS5_REP_CMD_NOT_SUPPORTED = 0x07


@dataclass
class UpstreamVPNConfig:
    """Target encrypted VPN Exit Node configuration used by the local gateway."""

    client_identity: KeyPair
    expected_server_pub: bytes
    server_host: str
    server_port: int
    transport: str = "tcp"


class LocalVPNGateway:
    """Authenticated local SOCKS5 + HTTP CONNECT gateway with Fail-Closed Kill Switch."""

    def __init__(
        self,
        lease_manager: LeaseManager,
        upstream: UpstreamVPNConfig,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        upstream_resolver: Callable[[MicroTunnelLease], UpstreamVPNConfig] | None = None,
    ) -> None:
        if bind_host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(
                f"LocalVPNGateway must bind to loopback only, refused: {bind_host!r}"
            )
        self.lease_manager = lease_manager
        self.upstream = upstream
        self.upstream_resolver = upstream_resolver
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.kill_switch_engaged: bool = False
        self._server: asyncio.Server | None = None
        self._active_tasks: set[asyncio.Task] = set()

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("LocalVPNGateway is not started")
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._dispatch_client, self.bind_host, self.bind_port
        )

    async def stop(self) -> None:
        for task in list(self._active_tasks):
            task.cancel()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def engage_kill_switch(self, revoke_leases: bool = False) -> None:
        """Fail-closed emergency cutoff: blocks all new connections & cancels active streams."""
        self.kill_switch_engaged = True
        if revoke_leases:
            self.lease_manager.revoke_all()
        for task in list(self._active_tasks):
            task.cancel()

    def disengage_kill_switch(self) -> None:
        self.kill_switch_engaged = False

    async def _dispatch_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            first_byte = await reader.readexactly(1)
            if first_byte[0] == SOCKS5_VER:
                await self._handle_socks5(reader, writer)
            else:
                await self._handle_http_connect(first_byte, reader, writer)
        except Exception:
            pass
        finally:
            if task is not None:
                self._active_tasks.discard(task)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Protocol 1: SOCKS5 (RFC 1928 + RFC 1929 Username/Password Auth)
    # ------------------------------------------------------------------

    async def _handle_socks5(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        nmethods = (await reader.readexactly(1))[0]
        methods = await reader.readexactly(nmethods)

        # Strictly require Username/Password auth (0x02); reject NO AUTH (0x00)
        if SOCKS5_AUTH_USERPASS not in methods:
            writer.write(bytes([SOCKS5_VER, SOCKS5_AUTH_NO_ACCEPTABLE]))
            await writer.drain()
            return

        writer.write(bytes([SOCKS5_VER, SOCKS5_AUTH_USERPASS]))
        await writer.drain()

        # RFC 1929 subnegotiation: [ver=0x01][ulen][uname][plen][passwd]
        auth_ver = (await reader.readexactly(1))[0]
        if auth_ver != 0x01:
            writer.write(bytes([0x01, 0x01]))
            await writer.drain()
            return
        ulen = (await reader.readexactly(1))[0]
        lease_id = (await reader.readexactly(ulen)).decode("utf-8", errors="replace")
        plen = (await reader.readexactly(1))[0]
        token = (await reader.readexactly(plen)).decode("utf-8", errors="replace")

        # Validate credentials exist & match (target scope checked after CONNECT request)
        lease = self.lease_manager.get_lease(lease_id)
        if (
            self.kill_switch_engaged
            or lease is None
            or not lease.is_active()
            or lease.auth_token != token
        ):
            writer.write(bytes([0x01, 0x01]))  # Auth failure
            await writer.drain()
            return

        writer.write(bytes([0x01, 0x00]))  # Auth success
        await writer.drain()

        # Parse SOCKS5 request: [ver][cmd][rsv][atyp][dst.addr][dst.port]
        req_head = await reader.readexactly(4)
        ver, cmd, _, atyp = req_head
        if ver != SOCKS5_VER or cmd != SOCKS5_CMD_CONNECT:
            await self._socks5_reply(writer, SOCKS5_REP_CMD_NOT_SUPPORTED)
            return

        if atyp == SOCKS5_ATYP_IPV4:
            target_host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == SOCKS5_ATYP_DOMAIN:
            dlen = (await reader.readexactly(1))[0]
            target_host = (await reader.readexactly(dlen)).decode("ascii")
        elif atyp == SOCKS5_ATYP_IPV6:
            target_host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            await self._socks5_reply(writer, SOCKS5_REP_GENERAL_FAILURE)
            return

        target_port = struct.unpack("!H", await reader.readexactly(2))[0]

        # Full authorization + scope + kill-switch check
        if self.kill_switch_engaged:
            await self._socks5_reply(writer, SOCKS5_REP_NOT_ALLOWED)
            return
        try:
            authorized_lease = self.lease_manager.authorize(
                lease_id, token, target_host, target_port
            )
        except LeaseError:
            await self._socks5_reply(writer, SOCKS5_REP_NOT_ALLOWED)
            return

        # Open encrypted VPN tunnel (Fail-Closed: never direct!)
        vpn_client = await self._open_encrypted_bridge(
            authorized_lease, target_host, target_port
        )
        if vpn_client is None:
            await self._socks5_reply(writer, SOCKS5_REP_UNREACHABLE)
            return

        await self._socks5_reply(writer, SOCKS5_REP_SUCCEEDED)
        await self._relay_local_and_vpn(authorized_lease, reader, writer, vpn_client)

    async def _socks5_reply(self, writer: asyncio.StreamWriter, rep: int) -> None:
        writer.write(bytes([SOCKS5_VER, rep, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0]))
        await writer.drain()

    # ------------------------------------------------------------------
    # Protocol 2: HTTP CONNECT Proxy (`Proxy-Authorization: Basic ...`)
    # ------------------------------------------------------------------

    async def _handle_http_connect(
        self,
        first_byte: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        rest = await reader.readuntil(b"\r\n\r\n")
        raw_req = (first_byte + rest).decode("ascii", errors="replace")
        lines = raw_req.split("\r\n")
        if not lines:
            return

        parts = lines[0].split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            await writer.drain()
            return

        if ":" not in parts[1]:
            writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await writer.drain()
            return
        target_host, raw_port = parts[1].rsplit(":", 1)
        target_port = int(raw_port)

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        proxy_auth = headers.get("proxy-authorization", "")
        if not proxy_auth.lower().startswith("basic "):
            writer.write(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b'Proxy-Authenticate: Basic realm="AgentVPN"\r\n\r\n'
            )
            await writer.drain()
            return

        try:
            decoded = base64.b64decode(proxy_auth.split(" ", 1)[1]).decode("utf-8")
            lease_id, token = decoded.split(":", 1)
        except Exception:
            writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            await writer.drain()
            return

        if self.kill_switch_engaged:
            writer.write(b"HTTP/1.1 503 Service Unavailable (Kill Switch Active)\r\n\r\n")
            await writer.drain()
            return

        try:
            authorized_lease = self.lease_manager.authorize(
                lease_id, token, target_host, target_port
            )
        except LeaseAuthError:
            writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            await writer.drain()
            return
        except (LeaseExpiredError, LeaseScopeError) as exc:
            writer.write(f"HTTP/1.1 403 Forbidden ({exc})\r\n\r\n".encode("ascii"))
            await writer.drain()
            return

        # Open encrypted VPN tunnel (Fail-Closed: never direct!)
        vpn_client = await self._open_encrypted_bridge(
            authorized_lease, target_host, target_port
        )
        if vpn_client is None:
            writer.write(b"HTTP/1.1 502 Bad Gateway (VPN Tunnel Fail-Closed)\r\n\r\n")
            await writer.drain()
            return

        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await self._relay_local_and_vpn(authorized_lease, reader, writer, vpn_client)

    # ------------------------------------------------------------------
    # Encrypted Tunnel Bridge & Fail-Closed Relay
    # ------------------------------------------------------------------

    async def _open_encrypted_bridge(
        self, lease: MicroTunnelLease, target_host: str, target_port: int
    ) -> VPNClient | None:
        cfg = self.upstream_resolver(lease) if self.upstream_resolver else self.upstream
        client = VPNClient(
            identity=cfg.client_identity,
            expected_server_pub=cfg.expected_server_pub,
            host=cfg.server_host,
            port=cfg.server_port,
            transport=cfg.transport,
        )
        try:
            await client.connect()
            assert client.session is not None
            cmd = json.dumps(
                {
                    "action": "connect",
                    "host": target_host,
                    "port": target_port,
                    "lease_id": lease.lease_id,
                }
            ).encode("utf-8")
            await client.session.send_encrypted(MessageType.CONTROL, cmd)
            msg_type, raw_resp = await client.session.recv_encrypted()
            resp = json.loads(raw_resp.decode("utf-8"))
            if msg_type != MessageType.CONTROL or resp.get("status") != "connected":
                await client.close()
                return None
            return client
        except Exception:
            await client.close()
            return None

    async def _relay_local_and_vpn(
        self,
        lease: MicroTunnelLease,
        local_reader: asyncio.StreamReader,
        local_writer: asyncio.StreamWriter,
        vpn_client: VPNClient,
    ) -> None:
        assert vpn_client.session is not None
        session = vpn_client.session

        async def _local_to_vpn() -> None:
            try:
                while True:
                    if self.kill_switch_engaged or not lease.is_active():
                        break
                    chunk = await local_reader.read(4096)
                    if not chunk:
                        await session.send_encrypted(MessageType.DATA, b"")
                        break
                    lease.bytes_sent += len(chunk)
                    await session.send_encrypted(MessageType.DATA, chunk)
            except Exception:
                pass

        async def _vpn_to_local() -> None:
            try:
                while True:
                    if self.kill_switch_engaged or not lease.is_active():
                        break
                    msg_type, chunk = await session.recv_encrypted()
                    if msg_type != MessageType.DATA or not chunk:
                        break
                    lease.bytes_received += len(chunk)
                    local_writer.write(chunk)
                    await local_writer.drain()
            except Exception:
                pass

        try:
            await asyncio.gather(_local_to_vpn(), _vpn_to_local())
        finally:
            await vpn_client.close()
