"""Encrypted VPN Server (Exit Node) & Client with Chameleon Transport Support (Phase 2).

Supports:
  - Strict Ed25519 peer allowlisting + X25519 ephemeral PFS handshake
  - Running over either 'tcp' or 'ws' (Chameleon Pluggable Transport)
  - Encrypted HEARTBEAT probes for real-time RTT latency measurement
  - Encrypted bidirectional TCP forwarding (Client -> Encrypted Tunnel -> Server -> Target)
  - Live transport morphing (`VPNClient.morph_transport(new_mode, new_port)`)
"""

from __future__ import annotations

import asyncio
import json
import time

from vpn.crypto import KeyPair
from vpn.handshake import SecureSession, client_handshake, server_handshake
from vpn.protocol import MessageType
from vpn.transport import TransportChannel, connect_transport, start_transport_server


class VPNServer:
    """Exit/Relay VPN server that accepts only allowlisted Ed25519 peers."""

    def __init__(
        self,
        identity: KeyPair,
        allowed_clients: set[bytes],
        host: str = "127.0.0.1",
        port: int = 0,
        transport: str = "tcp",
    ) -> None:
        self.identity = identity
        self.allowed_clients = set(allowed_clients)
        self.host = host
        self.port = port
        self.transport = transport
        self._server: asyncio.Server | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("VPNServer is not started")
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await start_transport_server(
            self.transport, self.host, self.port, self._handle_channel
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_channel(self, channel: TransportChannel) -> None:
        session = await server_handshake(channel, self.identity, self.allowed_clients)
        while True:
            try:
                msg_type, payload = await session.recv_encrypted()
            except (asyncio.IncompleteReadError, ConnectionError):
                break

            if msg_type == MessageType.HEARTBEAT:
                await session.send_encrypted(MessageType.HEARTBEAT, payload)
            elif msg_type == MessageType.CONTROL:
                cmd = json.loads(payload.decode("utf-8"))
                if cmd.get("action") == "connect":
                    await self._bridge_tcp_target(
                        session, cmd["host"], int(cmd["port"])
                    )
                    break  # Connection handed off to bidirectional tunnel until EOF
            elif msg_type == MessageType.DATA:
                # Default encrypted echo if no target bridge was opened
                await session.send_encrypted(MessageType.DATA, payload)

    async def _bridge_tcp_target(
        self, session: SecureSession, target_host: str, target_port: int
    ) -> None:
        """Open outbound TCP to (target_host, target_port) and relay encrypted frames both ways."""
        try:
            target_reader, target_writer = await asyncio.open_connection(
                target_host, target_port
            )
        except Exception as exc:
            await session.send_encrypted(
                MessageType.CONTROL,
                json.dumps({"status": "error", "detail": str(exc)}).encode("utf-8"),
            )
            return

        await session.send_encrypted(
            MessageType.CONTROL,
            json.dumps({"status": "connected"}).encode("utf-8"),
        )

        async def _tunnel_to_target() -> None:
            try:
                while True:
                    msg_type, chunk = await session.recv_encrypted()
                    if msg_type != MessageType.DATA or not chunk:
                        break
                    target_writer.write(chunk)
                    await target_writer.drain()
            except Exception:
                pass
            finally:
                try:
                    target_writer.write_eof()
                except Exception:
                    target_writer.close()

        async def _target_to_tunnel() -> None:
            try:
                while True:
                    chunk = await target_reader.read(4096)
                    if not chunk:
                        await session.send_encrypted(MessageType.DATA, b"")
                        break
                    await session.send_encrypted(MessageType.DATA, chunk)
            except Exception:
                pass

        await asyncio.gather(_tunnel_to_target(), _target_to_tunnel())
        target_writer.close()
        try:
            await target_writer.wait_closed()
        except Exception:
            pass


class VPNClient:
    """Client engine for connecting, measuring RTT, forwarding TCP, and morphing transports."""

    def __init__(
        self,
        identity: KeyPair,
        expected_server_pub: bytes,
        host: str = "127.0.0.1",
        port: int = 0,
        transport: str = "tcp",
    ) -> None:
        self.identity = identity
        self.expected_server_pub = expected_server_pub
        self.host = host
        self.port = port
        self.transport = transport
        self.session: SecureSession | None = None

    async def connect(self) -> SecureSession:
        channel = await connect_transport(self.transport, self.host, self.port)
        try:
            self.session = await client_handshake(
                channel, self.identity, self.expected_server_pub
            )
            return self.session
        except Exception:
            await channel.close()
            raise

    async def close(self) -> None:
        if self.session is not None:
            await self.session.close()
            self.session = None

    async def morph_transport(
        self, new_transport: str, new_port: int | None = None, new_host: str | None = None
    ) -> SecureSession:
        """Hot-swap the underlying Chameleon carrier (e.g., 'tcp' -> 'ws') with fresh PFS keys."""
        await self.close()
        self.transport = new_transport
        if new_port is not None:
            self.port = new_port
        if new_host is not None:
            self.host = new_host
        return await self.connect()

    async def ping_rtt_ms(self) -> float:
        """Send an encrypted HEARTBEAT and measure round-trip latency in milliseconds."""
        if self.session is None:
            raise RuntimeError("VPNClient is not connected")
        nonce = f"ping-{time.perf_counter_ns()}".encode("ascii")
        t0 = time.perf_counter()
        await self.session.send_encrypted(MessageType.HEARTBEAT, nonce)
        msg_type, resp = await self.session.recv_encrypted()
        rtt_ms = (time.perf_counter() - t0) * 1000.0
        if msg_type != MessageType.HEARTBEAT or resp != nonce:
            raise RuntimeError("Unexpected heartbeat response")
        return rtt_ms

    async def tunnel_request(
        self, target_host: str, target_port: int, payload: bytes
    ) -> bytes:
        """Open an encrypted TCP bridge to (target_host, target_port), send payload, read response."""
        if self.session is None:
            raise RuntimeError("VPNClient is not connected")

        cmd = json.dumps(
            {"action": "connect", "host": target_host, "port": target_port}
        ).encode("utf-8")
        await self.session.send_encrypted(MessageType.CONTROL, cmd)

        msg_type, raw_resp = await self.session.recv_encrypted()
        resp = json.loads(raw_resp.decode("utf-8"))
        if msg_type != MessageType.CONTROL or resp.get("status") != "connected":
            raise RuntimeError(f"Tunnel connect failed: {resp}")

        await self.session.send_encrypted(MessageType.DATA, payload)
        await self.session.send_encrypted(MessageType.DATA, b"")  # Signal client EOF

        received = bytearray()
        while True:
            r_type, chunk = await self.session.recv_encrypted()
            if r_type != MessageType.DATA or not chunk:
                break
            received.extend(chunk)
        return bytes(received)
