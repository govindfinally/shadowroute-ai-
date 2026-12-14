"""End-to-end tests for Phase 2: Chameleon Transport, Mutual Auth Handshake & Encrypted Tunnel."""

from __future__ import annotations

import asyncio
import pytest

from vpn.crypto import generate_identity_keypair
from vpn.handshake import HandshakeError
from vpn.tunnel import VPNClient, VPNServer


def _run(coro):
    return asyncio.run(coro)


def test_encrypted_tunnel_ping_over_raw_tcp():
    async def scenario():
        server_id = generate_identity_keypair()
        agent_id = generate_identity_keypair()

        server = VPNServer(
            identity=server_id,
            allowed_clients={agent_id.public_bytes},
            transport="tcp",
        )
        await server.start()
        try:
            client = VPNClient(
                identity=agent_id,
                expected_server_pub=server_id.public_bytes,
                port=server.bound_port,
                transport="tcp",
            )
            session = await client.connect()
            assert session.channel.transport_name == "tcp"
            rtt_ms = await client.ping_rtt_ms()
            assert rtt_ms >= 0.0
            await client.close()
        finally:
            await server.stop()

    _run(scenario())


def test_encrypted_tunnel_ping_over_chameleon_websocket():
    async def scenario():
        server_id = generate_identity_keypair()
        agent_id = generate_identity_keypair()

        server = VPNServer(
            identity=server_id,
            allowed_clients={agent_id.public_bytes},
            transport="ws",
        )
        await server.start()
        try:
            client = VPNClient(
                identity=agent_id,
                expected_server_pub=server_id.public_bytes,
                port=server.bound_port,
                transport="ws",
            )
            session = await client.connect()
            assert session.channel.transport_name == "ws"
            rtt_ms = await client.ping_rtt_ms()
            assert rtt_ms >= 0.0
            await client.close()
        finally:
            await server.stop()

    _run(scenario())


def test_unauthorized_client_is_rejected():
    async def scenario():
        server_id = generate_identity_keypair()
        allowed_agent = generate_identity_keypair()
        attacker_id = generate_identity_keypair()

        server = VPNServer(
            identity=server_id,
            allowed_clients={allowed_agent.public_bytes},
            transport="tcp",
        )
        await server.start()
        try:
            attacker_client = VPNClient(
                identity=attacker_id,
                expected_server_pub=server_id.public_bytes,
                port=server.bound_port,
                transport="tcp",
            )
            with pytest.raises(HandshakeError, match="unauthorized"):
                await attacker_client.connect()
        finally:
            await server.stop()

    _run(scenario())


def test_rogue_server_mitm_is_rejected_by_client():
    async def scenario():
        real_server_id = generate_identity_keypair()
        rogue_server_id = generate_identity_keypair()
        agent_id = generate_identity_keypair()

        rogue_server = VPNServer(
            identity=rogue_server_id,
            allowed_clients={agent_id.public_bytes},
            transport="ws",
        )
        await rogue_server.start()
        try:
            client = VPNClient(
                identity=agent_id,
                expected_server_pub=real_server_id.public_bytes,  # Expects REAL server
                port=rogue_server.bound_port,
                transport="ws",
            )
            with pytest.raises(HandshakeError, match="mismatch"):
                await client.connect()
        finally:
            await rogue_server.stop()

    _run(scenario())


def test_end_to_end_tcp_forwarding_and_live_transport_morph():
    async def scenario():
        # Start a local mock target service (simulates a remote internet server)
        async def _target_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            data = await reader.read(4096)
            writer.write(b"TARGET-ACK:" + data.upper())
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        target_server = await asyncio.start_server(_target_handler, "127.0.0.1", 0)
        target_port = target_server.sockets[0].getsockname()[1]

        server_id = generate_identity_keypair()
        agent_id = generate_identity_keypair()

        tcp_vpn = VPNServer(server_id, {agent_id.public_bytes}, transport="tcp")
        ws_vpn = VPNServer(server_id, {agent_id.public_bytes}, transport="ws")
        await tcp_vpn.start()
        await ws_vpn.start()

        try:
            client = VPNClient(
                identity=agent_id,
                expected_server_pub=server_id.public_bytes,
                port=tcp_vpn.bound_port,
                transport="tcp",
            )
            s1 = await client.connect()
            old_key = s1.session_key

            # Forward real TCP traffic through the encrypted 'tcp' carrier
            resp1 = await client.tunnel_request("127.0.0.1", target_port, b"hello-via-tcp")
            assert resp1 == b"TARGET-ACK:HELLO-VIA-TCP"

            # Morph live to Chameleon 'ws' carrier -> must get fresh PFS session key!
            s2 = await client.morph_transport("ws", new_port=ws_vpn.bound_port)
            assert s2.channel.transport_name == "ws"
            assert s2.session_key != old_key  # Perfect Forward Secrecy verified

            resp2 = await client.tunnel_request("127.0.0.1", target_port, b"hello-via-ws")
            assert resp2 == b"TARGET-ACK:HELLO-VIA-WS"
            await client.close()
        finally:
            await tcp_vpn.stop()
            await ws_vpn.stop()
            target_server.close()
            await target_server.wait_closed()

    _run(scenario())