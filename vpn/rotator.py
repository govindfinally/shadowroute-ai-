"""Optional Auto-Hop IP Rotator & Multi-Exit Pool Loader (Phase 6).

Allows the VPN to automatically jump to a different Exit Node (different IP)
on a configurable schedule (default: 3600 seconds = 1 hour), strictly OPTIONAL
(disabled by default until explicitly enabled by the user or Agent).

Plugs directly into `LocalVPNGateway(upstream_resolver=rotator.resolve_upstream)`
so every rotation immediately routes new connections through the new Exit IP
with fresh X25519 PFS keys — without restarting the gateway or dropping leases.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

from vpn.crypto import KeyPair
from vpn.gateway import UpstreamVPNConfig
from vpn.lease import MicroTunnelLease
from vpn.router import IntentRouter, RoutingError, VPNNode

DEFAULT_ROTATION_INTERVAL_SECONDS = 3600.0  # 1 hour


class ExitRotator:
    """Manages active Exit Node selection and optional periodic IP hopping."""

    def __init__(
        self,
        router: IntentRouter,
        client_identity: KeyPair,
        enabled: bool = False,
        interval_seconds: float = DEFAULT_ROTATION_INTERVAL_SECONDS,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self.router = router
        self.client_identity = client_identity
        self.enabled = enabled
        self.interval_seconds = interval_seconds

        self.current_node: VPNNode | None = None
        self.rotation_count: int = 0
        self.last_rotated_at: float = 0.0
        self.history: list[dict] = []
        self._task: asyncio.Task | None = None
        self._wake_event = asyncio.Event()

        # Pick an initial healthy exit node if one is already registered
        exits = self._healthy_exits()
        if exits:
            self._set_current(exits[0], reason="initial")

    def _healthy_exits(self) -> list[VPNNode]:
        return [
            n
            for n in self.router.list_nodes()
            if n.role == "exit" and n.healthy
        ]

    def _set_current(self, node: VPNNode, reason: str) -> VPNNode:
        self.current_node = node
        self.last_rotated_at = time.monotonic()
        self.history.append(
            {
                "node_id": node.node_id,
                "region": node.region,
                "host": node.host,
                "port": node.port,
                "transport": node.transport,
                "reason": reason,
                "timestamp": round(time.time(), 2),
            }
        )
        if len(self.history) > 20:
            self.history = self.history[-20:]
        return node

    def rotate_now(self, reason: str = "manual") -> VPNNode:
        """Jump immediately to a different healthy Exit Node (round-robin)."""
        exits = self._healthy_exits()
        if not exits:
            raise RoutingError("No healthy exit nodes available to rotate to")

        if self.current_node is None or len(exits) == 1:
            chosen = exits[0]
        else:
            ids = [n.node_id for n in exits]
            if self.current_node.node_id in ids:
                idx = (ids.index(self.current_node.node_id) + 1) % len(exits)
                chosen = exits[idx]
            else:
                chosen = exits[0]

        self.rotation_count += 1
        return self._set_current(chosen, reason=reason)

    def resolve_upstream(self, lease: MicroTunnelLease) -> UpstreamVPNConfig:
        """Dynamic `upstream_resolver` hook for `LocalVPNGateway`."""
        node = self.current_node
        if node is None or not node.healthy:
            node = self.rotate_now(reason="failover")
        return UpstreamVPNConfig(
            client_identity=self.client_identity,
            expected_server_pub=node.public_key,
            server_host=node.host,
            server_port=node.port,
            transport=node.transport,
        )

    def configure(
        self, enabled: bool | None = None, interval_seconds: float | None = None
    ) -> dict:
        """Enable/disable optional auto-hop or change interval live."""
        if interval_seconds is not None:
            if interval_seconds <= 0:
                raise ValueError("interval_seconds must be positive")
            self.interval_seconds = interval_seconds
        if enabled is not None:
            self.enabled = enabled
        self._wake_event.set()
        return self.status_dict()

    def status_dict(self) -> dict:
        next_in = None
        if self.enabled and self.last_rotated_at > 0:
            elapsed = time.monotonic() - self.last_rotated_at
            next_in = round(max(0.0, self.interval_seconds - elapsed), 2)
        return {
            "enabled": self.enabled,
            "interval_seconds": self.interval_seconds,
            "rotation_count": self.rotation_count,
            "next_rotation_in_seconds": next_in,
            "current_node": (
                self.current_node.to_telemetry_dict() if self.current_node else None
            ),
            "available_exit_count": len(self._healthy_exits()),
            "recent_hops": list(self.history[-5:]),
        }

    async def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        while True:
            self._wake_event.clear()
            if not self.enabled:
                await self._wake_event.wait()
                continue
            try:
                await asyncio.wait_for(
                    self._wake_event.wait(), timeout=self.interval_seconds
                )
            except asyncio.TimeoutError:
                if self.enabled:
                    try:
                        self.rotate_now(reason="scheduled")
                    except RoutingError:
                        pass


def load_exit_pool_into_router(config_path: Path, router: IntentRouter) -> int:
    """Load multiple remote Exit/Relay nodes from a JSON pool file into `router`."""
    data = json.loads(config_path.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    count = 0
    for item in nodes:
        router.register_node(
            VPNNode(
                node_id=item["node_id"],
                role=item.get("role", "exit"),
                region=item.get("region", "UNKNOWN"),
                host=item["host"],
                port=int(item["port"]),
                public_key=base64.b64decode(item["public_key_b64"]),
                transport=item.get("transport", "ws"),
            )
        )
        count += 1
    return count
