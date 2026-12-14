"""Tests for Phase 6: Optional 1-Hour Auto-Hop IP Rotator & Multi-Exit Pool."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

from vpn.agent_sdk import AgentVPNClient
from vpn.control_api import VPNControlAPI
from vpn.crypto import generate_identity_keypair
from vpn.gateway import LocalVPNGateway, UpstreamVPNConfig
from vpn.lease import LeaseManager
from vpn.rotator import (
    DEFAULT_ROTATION_INTERVAL_SECONDS,
    ExitRotator,
    load_exit_pool_into_router,
)
from vpn.router import IntentRouter, VPNNode
from vpn.tunnel import VPNServer


def _run(coro):
    return asyncio.run(coro)


def test_load_exit_pool_from_json(tmp_path: Path):
    k1 = generate_identity_keypair()
    k2 = generate_identity_keypair()
    pool_file = tmp_path / "exit_nodes.json"
    pool_file.write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "node_id": "exit-sg",
                        "role": "exit",
                        "region": "SG",
                        "host": "10.0.0.1",
                        "port": 8443,
                        "transport": "ws",
                        "public_key_b64": base64.b64encode(k1.public_bytes).decode("ascii"),
                    },
                    {
                        "node_id": "exit-de",
                        "role": "exit",
                        "region": "DE",
                        "host": "10.0.0.2",
                        "port": 8443,
                        "transport": "tcp",
                        "public_key_b64": base64.b64encode(k2.public_bytes).decode("ascii"),
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    router = IntentRouter(client_identity=generate_identity_keypair())
    count = load_exit_pool_into_router(pool_file, router)
    assert count == 2
    assert {n.node_id for n in router.list_nodes()} == {"exit-sg", "exit-de"}


def test_optional_auto_hop_rotation_and_control_api():
    async def scenario():
        agent_id = generate_identity_keypair()
        id_sg = generate_identity_keypair()
        id_de = generate_identity_keypair()
        id_us = generate_identity_keypair()

        srv_sg = VPNServer(id_sg, {agent_id.public_bytes}, transport="tcp")
        srv_de = VPNServer(id_de, {agent_id.public_bytes}, transport="ws")
        srv_us = VPNServer(id_us, {agent_id.public_bytes}, transport="tcp")
        await srv_sg.start()
        await srv_de.start()
        await srv_us.start()

        router = IntentRouter(client_identity=agent_id)
        router.register_node(VPNNode("exit-sg", "exit", "SG", "127.0.0.1", srv_sg.bound_port, id_sg.public_bytes, "tcp"))
        router.register_node(VPNNode("exit-de", "exit", "DE", "127.0.0.1", srv_de.bound_port, id_de.public_bytes, "ws"))
        router.register_node(VPNNode("exit-us", "exit", "US", "127.0.0.1", srv_us.bound_port, id_us.public_bytes, "tcp"))

        # Default: optional (enabled=False), interval=3600s (1 hour)
        rotator = ExitRotator(router=router, client_identity=agent_id)
        assert rotator.enabled is False
        assert rotator.interval_seconds == DEFAULT_ROTATION_INTERVAL_SECONDS
        assert rotator.current_node is not None
        first_id = rotator.current_node.node_id

        mgr = LeaseManager()
        gw = LocalVPNGateway(
            lease_manager=mgr,
            upstream=UpstreamVPNConfig(
                client_identity=agent_id,
                expected_server_pub=id_sg.public_bytes,
                server_host="127.0.0.1",
                server_port=srv_sg.bound_port,
            ),
            upstream_resolver=rotator.resolve_upstream,
        )
        await gw.start()

        api = VPNControlAPI(lease_manager=mgr, router=router, gateway=gw, rotator=rotator)
        await api.start()
        await rotator.start()

        try:
            sdk = AgentVPNClient(api_token=api.api_token, api_port=api.bound_port)

            # 1. Disabled by default -> stays on first_id even after waiting
            await asyncio.sleep(0.12)
            st0 = await sdk.rotation_status()
            assert st0["enabled"] is False
            assert st0["current_node"]["node_id"] == first_id

            # 2. Manual hop via API jumps immediately to a different exit node
            hop1 = await sdk.rotate_now()
            second_id = hop1["rotated_to"]["node_id"]
            assert second_id != first_id

            # 3. Enable scheduled auto-hop with a fast 0.1s test interval -> rotates automatically!
            await sdk.configure_rotation(enabled=True, interval_seconds=0.1)
            await asyncio.sleep(0.25)
            st_after = await sdk.rotation_status()
            assert st_after["enabled"] is True
            assert st_after["rotation_count"] >= 2

            # 4. Disable again -> stops rotating
            await sdk.configure_rotation(enabled=False)
            count_stopped = (await sdk.rotation_status())["rotation_count"]
            await asyncio.sleep(0.15)
            assert (await sdk.rotation_status())["rotation_count"] == count_stopped
        finally:
            await rotator.stop()
            await api.stop()
            await gw.stop()
            await srv_sg.stop()
            await srv_de.stop()
            await srv_us.stop()

    _run(scenario())
