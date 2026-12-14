"""End-to-end tests for Phase 3: Ephemeral Micro-Tunnel Leases, Scoped Gateway & Kill Switch."""

from __future__ import annotations

import asyncio
import base64
import socket
import struct
import time

import pytest

from vpn.crypto import generate_identity_keypair
from vpn.gateway import LocalVPNGateway, UpstreamVPNConfig
from vpn.lease import (
    LeaseAuthError,
    LeaseExpiredError,
    LeaseManager,
    LeaseScopeError,
)
from vpn.tunnel import VPNServer


def _run(coro):
    return asyncio.run(coro)


async def _start_mock_target():
    async def _handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(4096)
        writer.write(b"ECHO:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _http_connect_request(
    proxy_port: int,
    target_host: str,
    target_port: int,
    lease_id: str | None,
    token: str | None,
    payload: bytes = b"ping",
) -> tuple[str, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
        if lease_id is not None and token is not None:
            creds = base64.b64encode(f"{lease_id}:{token}".encode("utf-8")).decode("ascii")
            req += f"Proxy-Authorization: Basic {creds}\r\n"
        req += "\r\n"
        writer.write(req.encode("ascii"))
        await writer.drain()

        resp_head = (await reader.readuntil(b"\r\n\r\n")).decode("ascii")
        status_line = resp_head.split("\r\n", 1)[0]
        if "200" not in status_line:
            return status_line, b""

        writer.write(payload)
        await writer.drain()
        body = await reader.read(4096)
        return status_line, body
    finally:
        writer.close()
        await writer.wait_closed()


async def _socks5_connect_request(
    proxy_port: int,
    target_host: str,
    target_port: int,
    lease_id: str,
    token: str,
    payload: bytes = b"socks-ping",
) -> tuple[int, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        # Offer Username/Password auth (0x02)
        writer.write(b"\x05\x01\x02")
        await writer.drain()
        ver, chosen = await reader.readexactly(2)
        assert ver == 0x05 and chosen == 0x02

        # Send RFC 1929 credentials (lease_id, token)
        u = lease_id.encode("utf-8")
        p = token.encode("utf-8")
        writer.write(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        _, auth_status = await reader.readexactly(2)
        if auth_status != 0x00:
            return -1, b""

        # Send SOCKS5 CONNECT for IPv4 target
        req = (
            b"\x05\x01\x00\x01"
            + socket.inet_aton(target_host)
            + struct.pack("!H", target_port)
        )
        writer.write(req)
        await writer.drain()

        reply = await reader.readexactly(10)
        rep_code = reply[1]
        if rep_code != 0x00:
            return rep_code, b""

        writer.write(payload)
        await writer.drain()
        body = await reader.read(4096)
        return rep_code, body
    finally:
        writer.close()
        await writer.wait_closed()


# --- Unit Tests: LeaseManager ---


def test_lease_scope_ttl_and_revocation():
    mgr = LeaseManager()
    lease = mgr.issue_lease(
        owner="agent",
        ttl_seconds=0.15,
        allowed_targets=("*.github.com:443", "127.0.0.1:8080"),
        intent="MULTI_HOP",
    )

    # Valid authorization
    ok = mgr.authorize(lease.lease_id, lease.auth_token, "api.github.com", 443)
    assert ok.lease_id == lease.lease_id

    # Wrong token -> LeaseAuthError
    with pytest.raises(LeaseAuthError):
        mgr.authorize(lease.lease_id, "wrong-token", "api.github.com", 443)

    # Out-of-scope host or port -> LeaseScopeError
    with pytest.raises(LeaseScopeError):
        mgr.authorize(lease.lease_id, lease.auth_token, "evil.com", 443)
    with pytest.raises(LeaseScopeError):
        mgr.authorize(lease.lease_id, lease.auth_token, "api.github.com", 80)

    # Wait for TTL expiry -> LeaseExpiredError
    time.sleep(0.2)
    with pytest.raises(LeaseExpiredError):
        mgr.authorize(lease.lease_id, lease.auth_token, "api.github.com", 443)

    # Explicit revoke wipes token
    lease2 = mgr.issue_lease(owner="user", ttl_seconds=60.0)
    assert mgr.revoke_lease(lease2.lease_id) is True
    assert lease2.auth_token == ""
    with pytest.raises(LeaseExpiredError):
        mgr.authorize(lease2.lease_id, "", "127.0.0.1", 80)


# --- End-to-End Tests: Scoped Gateway + Encrypted VPN + Kill Switch ---


def test_authenticated_socks5_and_http_connect_through_encrypted_vpn():
    async def scenario():
        target_srv, target_port = await _start_mock_target()
        server_id = generate_identity_keypair()
        agent_id = generate_identity_keypair()

        vpn_srv = VPNServer(server_id, {agent_id.public_bytes}, transport="ws")
        await vpn_srv.start()

        mgr = LeaseManager()
        lease = mgr.issue_lease(
            owner="agent",
            ttl_seconds=60.0,
            allowed_targets=(f"127.0.0.1:{target_port}",),
            intent="FAST",
        )

        gw = LocalVPNGateway(
            lease_manager=mgr,
            upstream=UpstreamVPNConfig(
                client_identity=agent_id,
                expected_server_pub=server_id.public_bytes,
                server_host="127.0.0.1",
                server_port=vpn_srv.bound_port,
                transport="ws",
            ),
        )
        await gw.start()

        try:
            # 1. SOCKS5 through encrypted Chameleon 'ws' VPN
            rep, body = await _socks5_connect_request(
                gw.bound_port, "127.0.0.1", target_port, lease.lease_id, lease.auth_token, b"via-socks5"
            )
            assert rep == 0x00
            assert body == b"ECHO:via-socks5"

            # 2. HTTP CONNECT through encrypted Chameleon 'ws' VPN
            status, body2 = await _http_connect_request(
                gw.bound_port, "127.0.0.1", target_port, lease.lease_id, lease.auth_token, b"via-http"
            )
            assert "200" in status
            assert body2 == b"ECHO:via-http"
            assert lease.bytes_sent >= len(b"via-socks5") + len(b"via-http")
            assert lease.bytes_received >= len(b"ECHO:via-socks5") + len(b"ECHO:via-http")

            # 3. Unauthorized app (no auth / wrong token) is strictly blocked
            status_noauth, _ = await _http_connect_request(
                gw.bound_port, "127.0.0.1", target_port, None, None
            )
            assert "407" in status_noauth

            rep_bad, _ = await _socks5_connect_request(
                gw.bound_port, "127.0.0.1", target_port, lease.lease_id, "bad-token"
            )
            assert rep_bad == -1

            # 4. Out-of-scope port is blocked even with valid token
            status_scope, _ = await _http_connect_request(
                gw.bound_port, "127.0.0.1", target_port + 1, lease.lease_id, lease.auth_token
            )
            assert "403" in status_scope
        finally:
            await gw.stop()
            await vpn_srv.stop()
            target_srv.close()
            await target_srv.wait_closed()

    _run(scenario())


def test_fail_closed_kill_switch_and_vpn_down_protection():
    async def scenario():
        target_srv, target_port = await _start_mock_target()
        server_id = generate_identity_keypair()
        agent_id = generate_identity_keypair()

        vpn_srv = VPNServer(server_id, {agent_id.public_bytes}, transport="tcp")
        await vpn_srv.start()
        vpn_port = vpn_srv.bound_port

        mgr = LeaseManager()
        lease = mgr.issue_lease(
            owner="agent",
            ttl_seconds=60.0,
            allowed_targets=(f"127.0.0.1:{target_port}",),
        )

        gw = LocalVPNGateway(
            lease_manager=mgr,
            upstream=UpstreamVPNConfig(
                client_identity=agent_id,
                expected_server_pub=server_id.public_bytes,
                server_host="127.0.0.1",
                server_port=vpn_port,
                transport="tcp",
            ),
        )
        await gw.start()

        try:
            # 1. Manual Kill Switch blocks even valid lease
            gw.engage_kill_switch(revoke_leases=False)
            status_ks, _ = await _http_connect_request(
                gw.bound_port, "127.0.0.1", target_port, lease.lease_id, lease.auth_token
            )
            assert "503" in status_ks

            # 2. Disengage kill switch, but STOP the VPN Exit Server -> MUST fail closed (502),
            #    NEVER fall back to direct connection to target_srv!
            gw.disengage_kill_switch()
            await vpn_srv.stop()

            status_down, body_down = await _http_connect_request(
                gw.bound_port, "127.0.0.1", target_port, lease.lease_id, lease.auth_token
            )
            assert "502" in status_down
            assert body_down == b""
        finally:
            await gw.stop()
            target_srv.close()
            await target_srv.wait_closed()

    _run(scenario())
