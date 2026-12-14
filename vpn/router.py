"""Intent-Driven Multi-Path, Onion Multi-Hop & Telemetry Router (Phase 4).

Capabilities:
  1. Multi-Node Registry + Live RTT/Health Probing (`probe_all()`).
  2. Intent-Based Node Selection:
       - `FAST`: Lowest-RTT healthy Exit node
       - `GEO:<REGION>`: Lowest-RTT healthy Exit node in requested region
       - `RESILIENT`: Automatic failover across healthy Exit nodes
       - `MULTI_HOP`: True 2-hop Onion Encryption (`Client -> Relay -> Exit -> Target`)
  3. True Onion Chaining (`TunnelCarrierChannel`):
       Wraps an outer encrypted `SecureSession` (Client <-> Relay) as a `TransportChannel`
       and runs a second full Ed25519 + X25519 PFS handshake *inside* it directly with the
       Exit node. Relay never sees target host/plaintext; Exit never sees Client IP.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass

from vpn.crypto import KeyPair
from vpn.handshake import SecureSession, client_handshake
from vpn.protocol import Frame, MessageType
from vpn.transport import TransportChannel, connect_transport
from vpn.tunnel import VPNClient


class RoutingError(RuntimeError):
    """Raised when no healthy route or chain satisfies the requested intent."""


@dataclass
class VPNNode:
    """Represents a registered Relay or Exit VPN node with live telemetry."""

    node_id: str
    role: str  # "exit" or "relay"
    region: str
    host: str
    port: int
    public_key: bytes
    transport: str = "tcp"
    healthy: bool = True
    rtt_ms: float = float("inf")
    last_checked: float = 0.0
    consecutive_failures: int = 0

    def to_telemetry_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "role": self.role,
            "region": self.region,
            "host": self.host,
            "port": self.port,
            "transport": self.transport,
            "healthy": self.healthy,
            "rtt_ms": None if self.rtt_ms == float("inf") else round(self.rtt_ms, 2),
            "consecutive_failures": self.consecutive_failures,
        }


class TunnelCarrierChannel(TransportChannel):
    """Adapts an outer encrypted `SecureSession` (to a Relay) into a `TransportChannel`
    so an inner encrypted `SecureSession` (to an Exit node) can run inside it (Onion Hop).
    """

    transport_name = "onion-inner"

    def __init__(self, outer_session: SecureSession) -> None:
        self._outer = outer_session
        self._buf = bytearray()

    async def send_frame(self, frame: Frame) -> None:
        await self._outer.send_encrypted(MessageType.DATA, frame.encode())

    async def _read_exact_from_outer(self, n: int) -> bytes:
        while len(self._buf) < n:
            msg_type, chunk = await self._outer.recv_encrypted()
            if msg_type != MessageType.DATA or not chunk:
                raise asyncio.IncompleteReadError(bytes(self._buf), n)
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def recv_frame(self) -> Frame:
        header = await self._read_exact_from_outer(8)
        version, msg_type, payload_len = Frame.decode_header(header)
        payload = await self._read_exact_from_outer(payload_len) if payload_len > 0 else b""
        return Frame(msg_type=msg_type, payload=payload, version=version)

    async def close(self) -> None:
        try:
            await self._outer.send_encrypted(MessageType.DATA, b"")
        except Exception:
            pass
        await self._outer.close()


class IntentRouter:
    """Smart routing & telemetry engine selecting optimal paths/chains by intent."""

    def __init__(self, client_identity: KeyPair) -> None:
        self.client_identity = client_identity
        self._nodes: dict[str, VPNNode] = {}

    def register_node(self, node: VPNNode) -> None:
        self._nodes[node.node_id] = node

    def list_nodes(self) -> list[VPNNode]:
        return list(self._nodes.values())

    async def probe_node(self, node_id: str, timeout: float = 2.0) -> float | None:
        """Probe a single node with an authenticated encrypted HEARTBEAT and update telemetry."""
        node = self._nodes[node_id]
        client = VPNClient(
            identity=self.client_identity,
            expected_server_pub=node.public_key,
            host=node.host,
            port=node.port,
            transport=node.transport,
        )
        try:
            await asyncio.wait_for(client.connect(), timeout=timeout)
            rtt = await asyncio.wait_for(client.ping_rtt_ms(), timeout=timeout)
            node.healthy = True
            node.rtt_ms = rtt
            node.consecutive_failures = 0
            node.last_checked = time.time()
            return rtt
        except Exception:
            node.healthy = False
            node.rtt_ms = float("inf")
            node.consecutive_failures += 1
            node.last_checked = time.time()
            return None
        finally:
            await client.close()

    async def probe_all(self, timeout: float = 2.0) -> dict[str, dict]:
        """Concurrently probe all registered nodes and return their telemetry snapshot."""
        await asyncio.gather(
            *(self.probe_node(nid, timeout=timeout) for nid in list(self._nodes))
        )
        return {nid: node.to_telemetry_dict() for nid, node in self._nodes.items()}

    def _candidate_exits(self, region: str | None = None) -> list[VPNNode]:
        exits = [
            n
            for n in self._nodes.values()
            if n.role == "exit" and n.healthy and (region is None or n.region.upper() == region.upper())
        ]
        return sorted(exits, key=lambda n: n.rtt_ms)

    def _candidate_relays(self) -> list[VPNNode]:
        relays = [n for n in self._nodes.values() if n.role == "relay" and n.healthy]
        return sorted(relays, key=lambda n: n.rtt_ms)

    def select_exit_node(self, intent: str = "FAST", region: str | None = None) -> VPNNode:
        norm_intent = intent.upper()
        if norm_intent.startswith("GEO:"):
            region = norm_intent.split(":", 1)[1]
        candidates = self._candidate_exits(region=region)
        if not candidates:
            raise RoutingError(f"No healthy exit node available for intent={intent!r}, region={region!r}")
        return candidates[0]

    def select_multihop_chain(self, region: str | None = None) -> tuple[VPNNode, VPNNode]:
        relays = self._candidate_relays()
        exits = self._candidate_exits(region=region)
        if not relays or not exits:
            raise RoutingError("MULTI_HOP requires at least 1 healthy relay and 1 healthy exit node")
        for relay in relays:
            for exit_node in exits:
                if relay.node_id != exit_node.node_id:
                    return relay, exit_node
        raise RoutingError("No distinct (relay, exit) node pair available")

    async def _connect_direct_exit(
        self, exit_node: VPNNode, target_host: str, target_port: int
    ) -> SecureSession:
        channel = await connect_transport(exit_node.transport, exit_node.host, exit_node.port)
        try:
            session = await client_handshake(channel, self.client_identity, exit_node.public_key)
            cmd = json.dumps(
                {"action": "connect", "host": target_host, "port": target_port}
            ).encode("utf-8")
            await session.send_encrypted(MessageType.CONTROL, cmd)
            msg_type, raw_resp = await session.recv_encrypted()
            resp = json.loads(raw_resp.decode("utf-8"))
            if msg_type != MessageType.CONTROL or resp.get("status") != "connected":
                raise RoutingError(f"Exit node {exit_node.node_id} rejected connect: {resp}")
            return session
        except Exception:
            await channel.close()
            raise

    async def _connect_onion_multihop(
        self,
        relay: VPNNode,
        exit_node: VPNNode,
        target_host: str,
        target_port: int,
    ) -> SecureSession:
        """Build a 2-hop Onion Encrypted Session: Client -> Relay -> Exit -> Target."""
        # Hop 1 (Outer Layer): Client <-> Relay, asking Relay to forward TCP to Exit Node
        outer_session = await self._connect_direct_exit(relay, exit_node.host, exit_node.port)
        try:
            # Hop 2 (Inner Layer): Run full Ed25519 + X25519 handshake with Exit INSIDE outer_session
            inner_carrier = TunnelCarrierChannel(outer_session)
            inner_session = await client_handshake(
                inner_carrier, self.client_identity, exit_node.public_key
            )
            cmd = json.dumps(
                {"action": "connect", "host": target_host, "port": target_port}
            ).encode("utf-8")
            await inner_session.send_encrypted(MessageType.CONTROL, cmd)
            msg_type, raw_resp = await inner_session.recv_encrypted()
            resp = json.loads(raw_resp.decode("utf-8"))
            if msg_type != MessageType.CONTROL or resp.get("status") != "connected":
                raise RoutingError(f"Inner exit {exit_node.node_id} rejected connect: {resp}")
            return inner_session
        except Exception:
            await outer_session.close()
            raise

    async def open_intent_tunnel(
        self,
        intent: str,
        target_host: str,
        target_port: int,
        region: str | None = None,
    ) -> tuple[SecureSession, dict]:
        """Open an encrypted tunnel matching the requested intent (with auto-failover)."""
        norm_intent = intent.upper()

        if norm_intent == "MULTI_HOP":
            relay, exit_node = self.select_multihop_chain(region=region)
            session = await self._connect_onion_multihop(relay, exit_node, target_host, target_port)
            return session, {
                "intent": "MULTI_HOP",
                "hops": [relay.node_id, exit_node.node_id],
                "outer_transport": relay.transport,
            }

        if norm_intent.startswith("GEO:"):
            region = norm_intent.split(":", 1)[1]

        candidates = self._candidate_exits(region=region)
        if not candidates:
            raise RoutingError(f"No healthy exit nodes available for intent={intent!r}")

        last_err: Exception | None = None
        for exit_node in candidates:
            try:
                session = await self._connect_direct_exit(exit_node, target_host, target_port)
                return session, {
                    "intent": norm_intent,
                    "hops": [exit_node.node_id],
                    "transport": exit_node.transport,
                }
            except Exception as exc:
                exit_node.healthy = False
                exit_node.consecutive_failures += 1
                last_err = exc
                continue

        raise RoutingError(f"All candidate exit nodes failed (last error: {last_err})")

    async def request_with_intent(
        self,
        intent: str,
        target_host: str,
        target_port: int,
        payload: bytes,
        region: str | None = None,
    ) -> tuple[bytes, dict]:
        """High-level helper: send payload through intent-routed tunnel and return (response, route_info)."""
        session, route_info = await self.open_intent_tunnel(
            intent, target_host, target_port, region=region
        )
        try:
            await session.send_encrypted(MessageType.DATA, payload)
            await session.send_encrypted(MessageType.DATA, b"")
            received = bytearray()
            while True:
                msg_type, chunk = await session.recv_encrypted()
                if msg_type != MessageType.DATA or not chunk:
                    break
                received.extend(chunk)
            return bytes(received), route_info
        finally:
            await session.close()
