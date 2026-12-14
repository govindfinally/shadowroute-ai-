"""Tests for Phase 5: 1-Click Windows System Proxy Bridge & Python Agent VPN SDK."""

from __future__ import annotations

import asyncio

from vpn.agent_sdk import AgentVPNClient
from vpn.control_api import VPNControlAPI
from vpn.crypto import generate_identity_keypair
from vpn.gateway import LocalVPNGateway, UpstreamVPNConfig
from vpn.lease import LeaseManager
from vpn.router import IntentRouter, VPNNode
from vpn.system_proxy import OneClickUserBridge, WindowsSystemProxy
from vpn.tunnel import VPNServer


def _run(coro):
    return asyncio.run(coro)


async def _start_mock_target():
    async def _handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(4096)
        writer.write(b"ONECLICK-OK:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_windows_system_proxy_dry_run_snapshot_and_restore():
    proxy = WindowsSystemProxy(dry_run=True)
    assert proxy.is_active is False

    proxy.enable("127.0.0.1", 1081)
    assert proxy.is_active is True
    assert proxy._dry_state["ProxyEnable"] == 1
    assert proxy._dry_state["ProxyServer"] == "127.0.0.1:1081"

    proxy.restore()
    assert proxy.is_active is False
    assert proxy._dry_state["ProxyEnable"] == 0
    assert proxy._dry_state["ProxyServer"] is None


def test_oneclick_user_bridge_and_agent_sdk_end_to_end():
    async def scenario():
        target_srv, target_port = await _start_mock_target()
        server_id = generate_identity_keypair()
        user_id = generate_identity_keypair()

        vpn_srv = VPNServer(server_id, {user_id.public_bytes}, transport="ws")
        await vpn_srv.start()

        mgr = LeaseManager()
        router = IntentRouter(client_identity=user_id)
        router.register_node(
            VPNNode("exit-1", "exit", "LOCAL", "127.0.0.1", vpn_srv.bound_port, server_id.public_bytes, "ws")
        )
        gw = LocalVPNGateway(
            lease_manager=mgr,
            upstream=UpstreamVPNConfig(
                client_identity=user_id,
                expected_server_pub=server_id.public_bytes,
                server_host="127.0.0.1",
                server_port=vpn_srv.bound_port,
                transport="ws",
            ),
        )
        await gw.start()

        api = VPNControlAPI(lease_manager=mgr, router=router, gateway=gw)
        await api.start()

        bridge = OneClickUserBridge(gateway=gw, lease_manager=mgr)
        user_lease = await bridge.start(ttl_seconds=60.0)

        try:
            # 1. Browser-style HTTP CONNECT to 1-Click Bridge (NO manual auth header needed!)
            reader, writer = await asyncio.open_connection("127.0.0.1", bridge.bound_port)
            writer.write(
                f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            head = (await reader.readuntil(b"\r\n\r\n")).decode("ascii")
            assert "200" in head
            writer.write(b"browser-traffic")
            await writer.drain()
            body = await reader.read(4096)
            writer.close()
            await writer.wait_closed()
            assert body == b"ONECLICK-OK:browser-traffic"

            # 2. Agent SDK spawns its own scoped Ephemeral Micro-Tunnel & auto-revokes on exit
            sdk = AgentVPNClient(api_token=api.api_token, api_port=api.bound_port)
            st = await sdk.status()
            assert st["active_leases"] == 1  # Only user_lease so far

            async with sdk.micro_tunnel(
                owner="network-routing-agent",
                ttl_seconds=60.0,
                allowed_targets=[f"127.0.0.1:{target_port}"],
                intent="FAST",
            ) as tunnel:
                assert tunnel.http_proxy_url.startswith("http://lease_")
                assert tunnel.socks5_url.startswith("socks5h://lease_")
                st_during = await sdk.status()
                assert st_during["active_leases"] == 2  # User + Agent active simultaneously

            # After exiting `async with`, Agent's micro-tunnel is automatically revoked!
            st_after = await sdk.status()
            assert st_after["active_leases"] == 1

            # Stopping 1-Click Bridge automatically revokes the user lease too
            await bridge.stop()
            assert user_lease.revoked is True
            assert (await sdk.status())["active_leases"] == 0
        finally:
            await bridge.stop()
            await api.stop()
            await gw.stop()
            await vpn_srv.stop()
            target_srv.close()
            await target_srv.wait_closed()

    _run(scenario())
