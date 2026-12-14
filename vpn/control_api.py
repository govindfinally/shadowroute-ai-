"""Local Authenticated Control & Telemetry API for the VPN (Phase 4).

Exposes a zero-dependency async HTTP/JSON control plane strictly on `127.0.0.1`
protected by a constant-time Bearer token (`Authorization: Bearer <api_token>`).

Endpoints:
  - GET    /status            -> VPN status, kill switch state, active leases, node counts
  - GET    /nodes             -> Registered nodes + live RTT/health telemetry
  - POST   /probe             -> Concurrently probe all nodes and return fresh telemetry
  - GET    /leases            -> List active Micro-Tunnel leases (metadata & byte stats; no secrets)
  - POST   /leases            -> Issue a new Ephemeral Micro-Tunnel lease (returns auth_token once)
  - DELETE /leases/<lease_id> -> Immediately revoke a lease
  - POST   /kill-switch       -> Engage or disengage the Fail-Closed Kill Switch
"""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets

from vpn.gateway import LocalVPNGateway
from vpn.lease import LeaseManager
from vpn.rotator import ExitRotator
from vpn.router import IntentRouter


class VPNControlAPI:
    """Loopback-only, Bearer-authenticated HTTP/JSON Control & Telemetry Plane."""

    def __init__(
        self,
        lease_manager: LeaseManager,
        router: IntentRouter,
        gateway: LocalVPNGateway | None = None,
        rotator: ExitRotator | None = None,
        api_token: str | None = None,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
    ) -> None:
        if bind_host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(
                f"VPNControlAPI must bind to loopback only, refused: {bind_host!r}"
            )
        self.lease_manager = lease_manager
        self.router = router
        self.gateway = gateway
        self.rotator = rotator
        self.api_token = api_token or secrets.token_urlsafe(32)
        self.bind_host = bind_host
        self.bind_port = bind_port
        self._server: asyncio.Server | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("VPNControlAPI is not started")
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_http, self.bind_host, self.bind_port
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_json(
        self, writer: asyncio.StreamWriter, status_code: int, reason: str, data: dict
    ) -> None:
        body = json.dumps(data).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _handle_http(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("ascii", errors="replace").split("\r\n")
            if not lines or len(lines[0].split()) < 2:
                await self._send_json(writer, 400, "Bad Request", {"error": "malformed request"})
                return

            method, path = lines[0].split()[:2]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            # Strict Bearer Token Auth (constant-time)
            auth = headers.get("authorization", "")
            if not auth.startswith("Bearer ") or not hmac.compare_digest(
                auth[7:], self.api_token
            ):
                await self._send_json(writer, 401, "Unauthorized", {"error": "invalid api token"})
                return

            content_len = int(headers.get("content-length", "0"))
            raw_body = await reader.readexactly(content_len) if content_len > 0 else b""
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}

            await self._route_request(writer, method.upper(), path, body)
        except Exception as exc:
            try:
                await self._send_json(writer, 500, "Internal Server Error", {"error": str(exc)})
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _route_request(
        self, writer: asyncio.StreamWriter, method: str, path: str, body: dict
    ) -> None:
        if method == "GET" and path == "/status":
            nodes = self.router.list_nodes()
            await self._send_json(
                writer,
                200,
                "OK",
                {
                    "kill_switch_engaged": (
                        self.gateway.kill_switch_engaged if self.gateway else False
                    ),
                    "gateway_port": (
                        self.gateway.bound_port
                        if (self.gateway and self.gateway._server)
                        else None
                    ),
                    "active_leases": len(self.lease_manager.list_active()),
                    "total_nodes": len(nodes),
                    "healthy_nodes": sum(1 for n in nodes if n.healthy),
                },
            )
            return

        if method == "GET" and path == "/nodes":
            await self._send_json(
                writer,
                200,
                "OK",
                {"nodes": [n.to_telemetry_dict() for n in self.router.list_nodes()]},
            )
            return

        if method == "POST" and path == "/probe":
            telemetry = await self.router.probe_all()
            await self._send_json(writer, 200, "OK", {"telemetry": telemetry})
            return

        if method == "GET" and path == "/leases":
            active = [
                {
                    "lease_id": l.lease_id,
                    "owner": l.owner,
                    "intent": l.intent,
                    "allowed_targets": list(l.allowed_targets),
                    "remaining_seconds": round(l.remaining_seconds(), 2),
                    "bytes_sent": l.bytes_sent,
                    "bytes_received": l.bytes_received,
                }
                for l in self.lease_manager.list_active()
            ]
            await self._send_json(writer, 200, "OK", {"leases": active})
            return

        if method == "POST" and path == "/leases":
            owner = str(body.get("owner", "agent"))
            ttl = float(body.get("ttl_seconds", 300.0))
            targets = body.get("allowed_targets", ["*:*"])
            intent = str(body.get("intent", "FAST"))
            lease = self.lease_manager.issue_lease(
                owner=owner,
                ttl_seconds=ttl,
                allowed_targets=targets,
                intent=intent,
            )
            await self._send_json(
                writer,
                201,
                "Created",
                {
                    "lease_id": lease.lease_id,
                    "auth_token": lease.auth_token,
                    "owner": lease.owner,
                    "intent": lease.intent,
                    "allowed_targets": list(lease.allowed_targets),
                    "ttl_seconds": ttl,
                    "gateway_port": (
                        self.gateway.bound_port
                        if (self.gateway and self.gateway._server)
                        else None
                    ),
                },
            )
            return

        if method == "DELETE" and path.startswith("/leases/"):
            lease_id = path.split("/leases/", 1)[1]
            revoked = self.lease_manager.revoke_lease(lease_id)
            if not revoked:
                await self._send_json(writer, 404, "Not Found", {"error": "lease not found"})
                return
            await self._send_json(writer, 200, "OK", {"revoked": lease_id})
            return

        if method == "POST" and path == "/kill-switch":
            engaged = bool(body.get("engaged", True))
            revoke = bool(body.get("revoke_leases", False))
            if self.gateway is not None:
                if engaged:
                    self.gateway.engage_kill_switch(revoke_leases=revoke)
                else:
                    self.gateway.disengage_kill_switch()
            elif engaged and revoke:
                self.lease_manager.revoke_all()
            await self._send_json(
                writer,
                200,
                "OK",
                {"kill_switch_engaged": engaged, "leases_revoked": revoke},
            )
            return

        if method == "GET" and path == "/rotation":
            if self.rotator is None:
                await self._send_json(writer, 200, "OK", {"enabled": False, "configured": False})
                return
            await self._send_json(writer, 200, "OK", self.rotator.status_dict())
            return

        if method == "POST" and path == "/rotation":
            if self.rotator is None:
                await self._send_json(writer, 400, "Bad Request", {"error": "rotator not attached"})
                return
            enabled = body.get("enabled")
            interval = body.get("interval_seconds")
            status = self.rotator.configure(
                enabled=bool(enabled) if enabled is not None else None,
                interval_seconds=float(interval) if interval is not None else None,
            )
            await self._send_json(writer, 200, "OK", status)
            return

        if method == "POST" and path == "/rotate-now":
            if self.rotator is None:
                await self._send_json(writer, 400, "Bad Request", {"error": "rotator not attached"})
                return
            node = self.rotator.rotate_now(reason="api")
            await self._send_json(
                writer,
                200,
                "OK",
                {"rotated_to": node.to_telemetry_dict(), "rotation": self.rotator.status_dict()},
            )
            return

        await self._send_json(writer, 404, "Not Found", {"error": f"unknown route {method} {path}"})
