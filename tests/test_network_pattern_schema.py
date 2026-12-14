"""Unit tests for Phase A.1: Model #2 Network Telemetry Feature Schema & Standardizer."""

from __future__ import annotations

from pathlib import Path

import pytest

from infra.config import load_config
from models.network_pattern import (
    FEATURE_NAMES,
    NUM_FEATURES,
    NUM_PATTERN_CLASSES,
    FeatureStandardizer,
    NetworkPatternClass,
    TelemetrySnapshot,
    TelemetryWindow,
)


def _sample_snapshot(rtt_offset: float = 0.0) -> TelemetrySnapshot:
    return TelemetrySnapshot(
        nearby_device_count=12.0,
        new_device_delta=0.0,
        gateway_rtt_ms=2.4 + rtt_offset,
        end_to_end_rtt_ms=28.0 + rtt_offset,
        path_jitter_ms=1.1,
        hop_packet_loss_pct=0.0,
        route_hop_delta=0.0,
        throughput_mbps=180.0,
        link_utilization_pct=35.0,
        active_open_ports=6.0,
        unexpected_port_delta=0.0,
        unique_dest_fanout=14.0,
        syn_to_ack_ratio=1.02,
        small_packet_burst_ratio=0.12,
    )


def test_model_config_loaded_from_json() -> None:
    cfg = load_config()
    assert cfg.models.network_pattern.window_size == 6
    assert cfg.models.network_pattern.hidden_dim == 64
    assert cfg.models.network_pattern.latent_dim == 16
    assert NUM_FEATURES == 14
    assert NUM_PATTERN_CLASSES == 8
    assert int(NetworkPatternClass.CARRIER_THROTTLING) == 2


def test_snapshot_and_window_shapes() -> None:
    cfg = load_config()
    w_size = cfg.models.network_pattern.window_size
    snaps = tuple(_sample_snapshot(float(i)) for i in range(w_size))
    window = TelemetryWindow(snapshots=snaps)
    matrix = window.to_matrix()
    assert len(matrix) == w_size
    assert all(len(row) == len(FEATURE_NAMES) for row in matrix)


def test_snapshot_rejects_nan() -> None:
    bad = _sample_snapshot(float("nan"))
    with pytest.raises(ValueError, match="Invalid NaN/Inf"):
        bad.to_vector()


def test_standardizer_fit_transform_and_persistence(tmp_path: Path) -> None:
    rows = [_sample_snapshot(float(i * 5)).to_vector() for i in range(10)]
    scaler = FeatureStandardizer().fit(rows)
    assert scaler.is_fitted

    transformed = scaler.transform_matrix(rows)
    # Mean of standardized gateway_rtt_ms column (index 2) across training rows must be ~0.0
    col2_mean = sum(r[2] for r in transformed) / len(transformed)
    assert abs(col2_mean) < 1e-9

    save_path = tmp_path / "scaler.json"
    scaler.save(save_path)
    reloaded = FeatureStandardizer.load(save_path)
    assert reloaded.transform_vector(rows[0]) == pytest.approx(transformed[0])
