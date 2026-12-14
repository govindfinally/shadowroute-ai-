"""End-to-end tests for Phase 4: Intent Router, Onion Multi-Hop & Control/Telemetry API."""

from __future__ import annotations

import asyncio
import json

from vpn.control_api import VPNControlAPI
from vpn.crypto import generate_identity_keypair
from vpn.gateway import LocalVPNGateway, UpstreamVPNConfig
from vpn.lease import LeaseManager
from vpn.router import IntentRouter, VPNNode
from vpn.tunnel import VPNServer


def _run(coro):
    return asyncio.run(coro)


async def _start_mock_target():
    async def _handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        data = await reader.read(4096)
        writer.write(b"TARGET:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _api_call(
    port: int, method: str, path: str, token: str | None = None, body: dict | None = None
) -> tuple[int, dict]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        if token is not None:
            req += f"Authorization: Bearer {token}\r\n"
        if raw_body:
            req += f"Content-Type: application/json\r\nContent-Length: {len(raw_body)}\r\n"
        req += "Connection: close\r\n\r\n"
        writer.write(req.encode("ascii") + raw_body)
        await writer.drain()

        raw_resp = await reader.read()
        head, resp_body = raw_resp.split(b"\r\n\r\n", 1)
        status_code = int(head.decode("ascii").split("\r\n")[0].split()[1])
        return status_code, json.loads(resp_body.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()


def test_intent_routing_geo_and_automatic_failover():
    async def scenario():
        target_srv, target_port = await _start_mock_target()
        agent_id = generate_identity_keypair()
        exit_sg_id = generate_identity_keypair()
        exit_eu_id = generate_identity_keypair()

        srv_sg = VPNServer(exit_sg_id, {agent_id.public_bytes}, transport="tcp")
        srv_eu = VPNServer(exit_eu_id, {agent_id.public_bytes}, transport="ws")
        await srv_sg.start()
        await srv_eu.start()

        router = IntentRouter(client_identity=agent_id)
        router.register_node(
            VPNNode("exit-sg", "exit", "SG", "127.0.0.1", srv_sg.bound_port, exit_sg_id.public_bytes, "tcp")
        )
        router.register_node(
            VPNNode("exit-eu", "exit", "EU", "127.0.0.1", srv_eu.bound_port, exit_eu_id.public_bytes, "ws")
        )

        try:
            telemetry = await router.probe_all()
            assert telemetry["exit-sg"]["healthy"] is True
            assert telemetry["exit-eu"]["healthy"] is True
            assert telemetry["exit-sg"]["rtt_ms"] is not None

            # 1. GEO:EU intent must route specifically through exit-eu
            resp_eu, info_eu = await router.request_with_intent(
                "GEO:EU", "127.0.0.1", target_port, b"hello-eu"
            )
            assert resp_eu == b"TARGET:hello-eu"
            assert info_eu["hops"] == ["exit-eu"]

            # 2. Kill exit-sg -> RESILIENT intent must automatically fail over to exit-eu!
            await srv_sg.stop()
            resp_res, info_res = await router.request_with_intent(
                "RESILIENT", "127.0.0.1", target_port, b"failover-ok"
            )
            assert resp_res == b"TARGET:failover-ok"
            assert info_res["hops"] == ["exit-eu"]
        finally:
            await srv_sg.stop()
            await srv_eu.stop()
            target_srv.close()
            await target_srv.wait_closed()

    _run(scenario())


def test_true_onion_multihop_client_to_relay_to_exit_to_target():
    async def scenario():
        target_srv, target_port = await _start_mock_target()
        agent_id = generate_identity_keypair()
        relay_id = generate_identity_keypair()
        exit_id = generate_identity_keypair()

        # Outer hop uses Chameleon 'ws', Inner hop runs over encrypted Relay -> Exit ('tcp')!
        relay_srv = VPNServer(relay_id, {agent_id.public_bytes}, transport="ws")
        exit_srv = VPNServer(exit_id, {agent_id.public_bytes}, transport="tcp")
        await relay_srv.start()
        await exit_srv.start()

        router = IntentRouter(client_identity=agent_id)
        router.register_node(
            VPNNode("relay-in", "relay", "IN", "127.0.0.1", relay_srv.bound_port, relay_id.public_bytes, "ws")
        )
        router.register_node(
            VPNNode("exit-de", "exit", "DE", "127.0.0.1", exit_srv.bound_port, exit_id.public_bytes, "tcp")
        )

        try:
            await router.probe_all()
            resp, info = await router.request_with_intent(
                "MULTI_HOP", "127.0.0.1", target_port, b"double-onion-secret"
            )
            assert resp == b"TARGET:double-onion-secret"
            assert info["intent"] == "MULTI_HOP"
            assert info["hops"] == ["relay-in", "exit-de"]
            assert info["outer_transport"] == "ws"
        finally:
            await relay_srv.stop()
            await exit_srv.stop()
            target_srv.close()
            await target_srv.wait_closed()

    _run(scenario())


def test_authenticated_control_and_telemetry_api():
    async def scenario():
        agent_id = generate_identity_keypair()
        exit_id = generate_identity_keypair()
        exit_srv = VPNServer(exit_id, {agent_id.public_bytes}, transport="tcp")
        await exit_srv.start()

        mgr = LeaseManager()
        router = IntentRouter(client_identity=agent_id)
        router.register_node(
            VPNNode("exit-1", "exit", "SG", "127.0.0.1", exit_srv.bound_port, exit_id.public_bytes, "tcp")
        )
        gw = LocalVPNGateway(
            lease_manager=mgr,
            upstream=UpstreamVPNConfig(
                client_identity=agent_id,
                expected_server_pub=exit_id.public_bytes,
                server_host="127.0.0.1",
                server_port=exit_srv.bound_port,
                transport="tcp",
            ),
        )
        await gw.start()

        api = VPNControlAPI(lease_manager=mgr, router=router, gateway=gw)
        await api.start()

        try:
            # 1. Missing or invalid Bearer token -> 401 Unauthorized
            code_unauth, _ = await _api_call(api.bound_port, "GET", "/status", token=None)
            assert code_unauth == 401
            code_bad, _ = await _api_call(api.bound_port, "GET", "/status", token="wrong")
            assert code_bad == 401

            # 2. POST /probe returns live telemetry
            code_probe, probe_data = await _api_call(
                api.bound_port, "POST", "/probe", token=api.api_token
            )
            assert code_probe == 200
            assert probe_data["telemetry"]["exit-1"]["healthy"] is True

            # 3. POST /leases issues a new Ephemeral Micro-Tunnel lease
            code_new, lease_data = await _api_call(
                api.bound_port,
                "POST",
                "/leases",
                token=api.api_token,
                body={
                    "owner": "ai-agent",
                    "ttl_seconds": 120,
                    "allowed_targets": ["*.example.com:443"],
                    "intent": "FAST",
                },
            )
            assert code_new == 201
            lease_id = lease_data["lease_id"]
            assert len(lease_data["auth_token"]) > 20
            assert lease_data["gateway_port"] == gw.bound_port

            # 4. GET /leases lists metadata WITHOUT leaking auth_token
            code_list, list_data = await _api_call(
                api.bound_port, "GET", "/leases", token=api.api_token
            )
            assert code_list == 200
            assert len(list_data["leases"]) == 1
            assert "auth_token" not in list_data["leases"][0]

            # 5. POST /kill-switch engages fail-closed cutoff & revokes leases
            code_ks, ks_data = await _api_call(
                api.bound_port,
                "POST",
                "/kill-switch",
                token=api.api_token,
                body={"engaged": True, "revoke_leases": True},
            )
            assert code_ks == 200
            assert ks_data["kill_switch_engaged"] is True
            assert gw.kill_switch_engaged is True

            # 6. GET /status reflects kill switch + 0 active leases
            code_st, st_data = await _api_call(
                api.bound_port, "GET", "/status", token=api.api_token
            )
            assert code_st == 200
            assert st_data["kill_switch_engaged"] is True
            assert st_data["active_leases"] == 0

            # 7. DELETE non-existent / already revoked lease check
            code_del, _ = await _api_call(
                api.bound_port, "DELETE", f"/leases/{lease_id}", token=api.api_token
            )
            assert code_del == 200
        finally:
            await api.stop()
            await gw.stop()
            await exit_srv.stop()

    _run(scenario())
