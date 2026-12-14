"""Zero-Dependency Async Python SDK for AI Agents to Control & Use the VPN (Phase 5).

Usage inside any Python Agent or Tool:
    vpn = AgentVPNClient(api_host="127.0.0.1", api_port=8081, api_token="...")
    status = await vpn.status()

    # Spawn a Just-In-Time Ephemeral Micro-Tunnel (auto-revoked on exit!):
    async with vpn.micro_tunnel(
        owner="network-routing-agent",
        ttl_seconds=120,
        allowed_targets=["*.github.com:443"],
        intent="FAST",
    ) as tunnel:
        # Plug tunnel.http_proxy_url or tunnel.socks5_url into httpx / aiohttp / curl!
        print(tunnel.http_proxy_url)
"""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from dataclasses import dataclass


class AgentVPNError(RuntimeError):
    """Raised when the VPN Control API returns a non-2xx status."""


@dataclass(frozen=True)
class ActiveMicroTunnel:
    """Scoped, short-lived VPN tunnel lease ready for Agent HTTP/SOCKS5 clients."""

    lease_id: str
    auth_token: str
    gateway_port: int | None
    intent: str
    allowed_targets: tuple[str, ...]

    @property
    def http_proxy_url(self) -> str:
        if self.gateway_port is None:
            raise AgentVPNError("VPN gateway port is unavailable")
        return f"http://{self.lease_id}:{self.auth_token}@127.0.0.1:{self.gateway_port}"

    @property
    def socks5_url(self) -> str:
        if self.gateway_port is None:
            raise AgentVPNError("VPN gateway port is unavailable")
        return f"socks5h://{self.lease_id}:{self.auth_token}@127.0.0.1:{self.gateway_port}"


class AgentVPNClient:
    """Async client for the VPN Control & Telemetry API (`vpn/control_api.py`)."""

    def __init__(
        self,
        api_token: str,
        api_host: str = "127.0.0.1",
        api_port: int = 8081,
    ) -> None:
        self.api_token = api_token
        self.api_host = api_host
        self.api_port = api_port

    async def _request(
        self, method: str, path: str, body: dict | None = None
    ) -> dict:
        reader, writer = await asyncio.open_connection(self.api_host, self.api_port)
        try:
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {self.api_host}:{self.api_port}\r\n"
                f"Authorization: Bearer {self.api_token}\r\n"
            )
            if raw_body:
                req += (
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(raw_body)}\r\n"
                )
            req += "Connection: close\r\n\r\n"
            writer.write(req.encode("ascii") + raw_body)
            await writer.drain()

            raw_resp = await reader.read()
            head, resp_body = raw_resp.split(b"\r\n\r\n", 1)
            status_code = int(head.decode("ascii").split("\r\n")[0].split()[1])
            data = json.loads(resp_body.decode("utf-8")) if resp_body else {}
            if status_code < 200 or status_code >= 300:
                raise AgentVPNError(f"Control API {method} {path} -> {status_code}: {data}")
            return data
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def status(self) -> dict:
        return await self._request("GET", "/status")

    async def nodes(self) -> list[dict]:
        return (await self._request("GET", "/nodes"))["nodes"]

    async def probe_nodes(self) -> dict:
        return (await self._request("POST", "/probe"))["telemetry"]

    async def list_leases(self) -> list[dict]:
        return (await self._request("GET", "/leases"))["leases"]

    async def issue_lease(
        self,
        owner: str = "ai-agent",
        ttl_seconds: float = 120.0,
        allowed_targets: list[str] | tuple[str, ...] = ("*:*",),
        intent: str = "FAST",
    ) -> ActiveMicroTunnel:
        resp = await self._request(
            "POST",
            "/leases",
            body={
                "owner": owner,
                "ttl_seconds": ttl_seconds,
                "allowed_targets": list(allowed_targets),
                "intent": intent,
            },
        )
        return ActiveMicroTunnel(
            lease_id=resp["lease_id"],
            auth_token=resp["auth_token"],
            gateway_port=resp.get("gateway_port"),
            intent=resp["intent"],
            allowed_targets=tuple(resp["allowed_targets"]),
        )

    async def revoke_lease(self, lease_id: str) -> None:
        await self._request("DELETE", f"/leases/{lease_id}")

    async def set_kill_switch(self, engaged: bool, revoke_leases: bool = False) -> dict:
        return await self._request(
            "POST",
            "/kill-switch",
            body={"engaged": engaged, "revoke_leases": revoke_leases},
        )

    async def rotation_status(self) -> dict:
        return await self._request("GET", "/rotation")

    async def configure_rotation(
        self, enabled: bool | None = None, interval_seconds: float | None = None
    ) -> dict:
        payload: dict = {}
        if enabled is not None:
            payload["enabled"] = enabled
        if interval_seconds is not None:
            payload["interval_seconds"] = interval_seconds
        return await self._request("POST", "/rotation", body=payload)

    async def rotate_now(self) -> dict:
        return await self._request("POST", "/rotate-now")

    @asynccontextmanager
    async def micro_tunnel(
        self,
        owner: str = "ai-agent",
        ttl_seconds: float = 120.0,
        allowed_targets: list[str] | tuple[str, ...] = ("*:*",),
        intent: str = "FAST",
    ):
        """Context manager: spawns an Ephemeral Micro-Tunnel and auto-revokes it on exit."""
        tunnel = await self.issue_lease(
            owner=owner,
            ttl_seconds=ttl_seconds,
            allowed_targets=allowed_targets,
            intent=intent,
        )
        try:
            yield tunnel
        finally:
            try:
                await self.revoke_lease(tunnel.lease_id)
            except Exception:
                pass
