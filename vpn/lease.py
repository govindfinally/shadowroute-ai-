"""Ephemeral Micro-Tunnel Lease Manager (Phase 3).

Instead of a permanent, wide-open VPN tunnel, every agent task or operator
session is granted a short-lived cryptographic Capability Lease:
  - `lease_id`: Unique lease identifier
  - `auth_token`: High-entropy 256-bit secret token (constant-time verified)
  - `ttl_seconds`: Auto-expiration window
  - `allowed_targets`: Scoped host:port glob patterns (e.g., '*.github.com:443', '*:*')
  - `intent`: Routing intent profile ('FAST', 'MULTI_HOP', 'RESILIENT')
"""

from __future__ import annotations

import fnmatch
import hmac
import secrets
import time
from dataclasses import dataclass, field


class LeaseError(PermissionError):
    """Base error for Micro-Tunnel lease authorization failures."""


class LeaseAuthError(LeaseError):
    """Raised when lease_id is unknown or auth_token does not match."""


class LeaseExpiredError(LeaseError):
    """Raised when a lease has expired or been explicitly revoked."""


class LeaseScopeError(LeaseError):
    """Raised when the requested target host:port is outside the lease's allowed scope."""


@dataclass
class MicroTunnelLease:
    """Represents a single time-bound, target-scoped Micro-Tunnel capability."""

    lease_id: str
    owner: str
    auth_token: str
    intent: str
    allowed_targets: tuple[str, ...]
    created_at: float
    expires_at: float
    revoked: bool = False
    bytes_sent: int = 0
    bytes_received: int = 0
    metadata: dict[str, str] = field(default_factory=dict)

    def is_active(self, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        return (not self.revoked) and (current < self.expires_at)

    def remaining_seconds(self, now: float | None = None) -> float:
        current = time.monotonic() if now is None else now
        if self.revoked:
            return 0.0
        return max(0.0, self.expires_at - current)

    def is_target_allowed(self, host: str, port: int) -> bool:
        """Check whether (host, port) matches any allowed_targets pattern ('host_glob:port_or_*')."""
        host_norm = host.strip().lower()
        port_str = str(port)
        for pattern in self.allowed_targets:
            if ":" in pattern:
                host_pat, port_pat = pattern.rsplit(":", 1)
            else:
                host_pat, port_pat = pattern, "*"

            host_ok = fnmatch.fnmatch(host_norm, host_pat.strip().lower())
            port_ok = port_pat.strip() == "*" or port_pat.strip() == port_str
            if host_ok and port_ok:
                return True
        return False


class LeaseManager:
    """Issues, validates, tracks, and revokes Ephemeral Micro-Tunnel leases."""

    def __init__(self) -> None:
        self._leases: dict[str, MicroTunnelLease] = {}

    def issue_lease(
        self,
        owner: str,
        ttl_seconds: float = 300.0,
        allowed_targets: tuple[str, ...] | list[str] = ("*:*",),
        intent: str = "FAST",
        metadata: dict[str, str] | None = None,
    ) -> MicroTunnelLease:
        """Create and register a new Ephemeral Micro-Tunnel lease."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if not allowed_targets:
            raise ValueError("allowed_targets cannot be empty")

        now = time.monotonic()
        lease = MicroTunnelLease(
            lease_id=f"lease_{secrets.token_hex(8)}",
            owner=owner,
            auth_token=secrets.token_urlsafe(32),
            intent=intent.upper(),
            allowed_targets=tuple(allowed_targets),
            created_at=now,
            expires_at=now + ttl_seconds,
            metadata=dict(metadata) if metadata else {},
        )
        self._leases[lease.lease_id] = lease
        return lease

    def get_lease(self, lease_id: str) -> MicroTunnelLease | None:
        return self._leases.get(lease_id)

    def authorize(
        self,
        lease_id: str,
        token: str,
        target_host: str,
        target_port: int,
    ) -> MicroTunnelLease:
        """Strictly verify lease identity, token, TTL, and target host:port scope."""
        lease = self._leases.get(lease_id)
        if lease is None:
            raise LeaseAuthError(f"Unknown lease_id: {lease_id}")

        if lease.revoked:
            raise LeaseExpiredError(f"Lease revoked: {lease_id}")

        if not hmac.compare_digest(lease.auth_token, token):
            raise LeaseAuthError(f"Invalid auth token for lease: {lease_id}")

        if not lease.is_active():
            raise LeaseExpiredError(f"Lease expired: {lease_id}")

        if not lease.is_target_allowed(target_host, target_port):
            raise LeaseScopeError(
                f"Target {target_host}:{target_port} is outside scope {lease.allowed_targets}"
            )

        return lease

    def revoke_lease(self, lease_id: str) -> bool:
        """Immediately revoke a lease and wipe its auth token."""
        lease = self._leases.get(lease_id)
        if lease is None:
            return False
        lease.revoked = True
        lease.auth_token = ""
        return True

    def revoke_all(self) -> int:
        """Emergency kill: revoke every active lease and wipe all tokens."""
        count = 0
        for lease in self._leases.values():
            if not lease.revoked:
                lease.revoked = True
                lease.auth_token = ""
                count += 1
        return count

    def list_active(self) -> list[MicroTunnelLease]:
        """Return all currently active (non-revoked, non-expired) leases."""
        now = time.monotonic()
        return [l for l in self._leases.values() if l.is_active(now)]
