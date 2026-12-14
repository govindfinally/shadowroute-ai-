"""
Phase A.1 — Network Telemetry Feature Schema & Z-Score Standardizer (Model #2)
==============================================================================
Architecture Plane:
  Plane 2 (Cognitive Plane) <-> Plane 4 (Go Network Analyzer data contract).

Purpose:
  Converts raw network observations (nearby connected devices, gateways, hop latency,
  jitter, packet loss, link speed/throughput, port changes, and flow burst ratios)
  into fixed-order numerical vectors and standardized rolling time windows `[T, F]`
  ready for PyTorch GPU tensors.
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from enum import IntEnum
from pathlib import Path
from typing import Dict, List, Sequence


class NetworkPatternClass(IntEnum):
    """
    Supervised pattern labels learned by Model #2's classification head.
    Using IntEnum maps every human-readable pattern directly to a PyTorch class index (0..7).
    """

    NORMAL_BASELINE = 0
    ISP_GATEWAY_CONGESTION = 1
    CARRIER_THROTTLING = 2
    NEW_NEARBY_DEVICE_SPIKE = 3
    UNEXPECTED_PORT_EXPOSURE = 4
    PORT_SWEEP_ACTIVITY = 5
    ROUTE_LOOP_OR_FLAP = 6
    BANDWIDTH_SATURATION = 7


# Exact ordered feature list (F = 14). Changing this tuple alters Model #2's input layer size.
FEATURE_NAMES: tuple[str, ...] = (
    # 1. Nearby LAN / Subnet Topology Features
    "nearby_device_count",       # Active neighbour IPs discovered on local/authorized subnet
    "new_device_delta",          # Newly appeared unknown MAC/IPs vs rolling baseline
    # 2. Gateway & Hop-by-Hop Route Features
    "gateway_rtt_ms",            # Round-trip latency to first-hop default gateway (ms)
    "end_to_end_rtt_ms",         # End-to-end target / exit path round-trip latency (ms)
    "path_jitter_ms",            # Standard deviation of hop RTTs across current probe burst (ms)
    "hop_packet_loss_pct",       # Worst-hop packet loss percentage along active route (0..100)
    "route_hop_delta",           # Change in hop count vs normal path (detects loops/reroutes)
    # 3. Link Speed & Throughput Features
    "throughput_mbps",           # Measured downstream/upstream transfer speed (Mbps)
    "link_utilization_pct",      # Percentage of estimated link capacity currently consumed (0..100)
    # 4. Port & Flow Pattern Features
    "active_open_ports",         # Total open/listening ports across monitored subnet hosts
    "unexpected_port_delta",     # Newly opened ports not seen in baseline inventory
    "unique_dest_fanout",        # Distinct destination IPs/ports contacted per time slice
    "syn_to_ack_ratio",          # Ratio of TCP SYN attempts to established ACK flows
    "small_packet_burst_ratio",  # Fraction of <128B packets in high-frequency bursts (0..1)
)

NUM_FEATURES: int = len(FEATURE_NAMES)
NUM_PATTERN_CLASSES: int = len(NetworkPatternClass)


@dataclass(frozen=True)
class TelemetrySnapshot:
    """Single point-in-time network observation emitted by the Network Analyzer."""

    nearby_device_count: float
    new_device_delta: float
    gateway_rtt_ms: float
    end_to_end_rtt_ms: float
    path_jitter_ms: float
    hop_packet_loss_pct: float
    route_hop_delta: float
    throughput_mbps: float
    link_utilization_pct: float
    active_open_ports: float
    unexpected_port_delta: float
    unique_dest_fanout: float
    syn_to_ack_ratio: float
    small_packet_burst_ratio: float

    def to_vector(self) -> List[float]:
        """Exports the 14 features in strict `FEATURE_NAMES` order."""
        raw_map = asdict(self)
        vec: List[float] = []
        for name in FEATURE_NAMES:
            val = float(raw_map[name])
            if math.isnan(val) or math.isinf(val):
                raise ValueError(f"Invalid NaN/Inf value in feature '{name}': {val}")
            vec.append(val)
        return vec

    @classmethod
    def from_dict(cls, payload: Dict[str, float]) -> "TelemetrySnapshot":
        """Constructs a validated snapshot from JSON decoded from Go Analyzer / MCP."""
        cleaned = {name: float(payload[name]) for name in FEATURE_NAMES}
        return cls(**cleaned)


@dataclass(frozen=True)
class TelemetryWindow:
    """
    Rolling temporal sequence of `T` consecutive snapshots (shape `[T, 14]`).
    Why a window instead of 1 snapshot? Patterns like route flapping, throttling,
    or port sweeps unfold across time steps, not in a single frozen instant.
    """

    snapshots: tuple[TelemetrySnapshot, ...]

    def to_matrix(self) -> List[List[float]]:
        """Returns 2D matrix `[T, NUM_FEATURES]`."""
        if not self.snapshots:
            raise ValueError("TelemetryWindow cannot be empty")
        return [snap.to_vector() for snap in self.snapshots]


class FeatureStandardizer:
    """
    Z-Score Feature Standardizer: z_i = (x_i - mean_i) / std_i.

    WHY THIS MATTERS FOR TRAINING:
      `throughput_mbps` might be 300.0 while `small_packet_burst_ratio` is 0.08.
      Without standardization, large-scale numbers dominate neural gradients and slow learning.
      CRITICAL ML RULE: Call `fit()` ONLY on the Training Split, then save & reuse on Val/Test/Live!
    """

    def __init__(
        self,
        means: Sequence[float] | None = None,
        stds: Sequence[float] | None = None,
        eps: float = 1e-6,
    ) -> None:
        self.eps = eps
        self.means: List[float] = list(means) if means is not None else []
        self.stds: List[float] = list(stds) if stds is not None else []

    @property
    def is_fitted(self) -> bool:
        return len(self.means) == NUM_FEATURES and len(self.stds) == NUM_FEATURES

    def fit(self, vectors: Sequence[Sequence[float]]) -> "FeatureStandardizer":
        """Computes per-feature mean and standard deviation from training vectors `[N, F]`."""
        n = len(vectors)
        if n < 2:
            raise ValueError("Need at least 2 feature vectors to fit FeatureStandardizer")

        means = [0.0] * NUM_FEATURES
        for row in vectors:
            if len(row) != NUM_FEATURES:
                raise ValueError(f"Expected {NUM_FEATURES} features, got {len(row)}")
            for j, val in enumerate(row):
                means[j] += float(val)
        means = [m / n for m in means]

        variances = [0.0] * NUM_FEATURES
        for row in vectors:
            for j, val in enumerate(row):
                diff = float(val) - means[j]
                variances[j] += diff * diff

        # Use sample variance (n - 1) and guard zero-variance features with eps
        stds = [max(math.sqrt(v / (n - 1)), self.eps) for v in variances]
        self.means = means
        self.stds = stds
        return self

    def transform_vector(self, vector: Sequence[float]) -> List[float]:
        if not self.is_fitted:
            raise RuntimeError("FeatureStandardizer must be fitted before transform")
        if len(vector) != NUM_FEATURES:
            raise ValueError(f"Expected {NUM_FEATURES} features, got {len(vector)}")
        return [(float(vector[j]) - self.means[j]) / self.stds[j] for j in range(NUM_FEATURES)]

    def transform_matrix(self, matrix: Sequence[Sequence[float]]) -> List[List[float]]:
        """Transforms a `[T, F]` temporal window or `[N, F]` batch."""
        return [self.transform_vector(row) for row in matrix]

    def save(self, path: Path) -> None:
        if not self.is_fitted:
            raise RuntimeError("Cannot save unfitted FeatureStandardizer")
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "feature_names": list(FEATURE_NAMES),
            "means": self.means,
            "stds": self.stds,
            "eps": self.eps,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "FeatureStandardizer":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if tuple(raw.get("feature_names", ())) != FEATURE_NAMES:
            raise ValueError("Saved standardizer feature_names do not match current FEATURE_NAMES")
        return cls(means=raw["means"], stds=raw["stds"], eps=float(raw.get("eps", 1e-6)))
