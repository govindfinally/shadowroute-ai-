"""Unit tests for Phase A.2: Model #2 Dual-Head PyTorch Neural Architecture."""

from __future__ import annotations

import torch

from infra.config import load_config
from models.network_pattern.architecture import (
    DualHeadNetworkPatternNet,
    resolve_torch_device,
)
from models.network_pattern.schema import (
    NUM_FEATURES,
    NUM_PATTERN_CLASSES,
    NetworkPatternClass,
)


def test_device_resolution_and_forward_shapes() -> None:
    cfg = load_config()
    device = resolve_torch_device(cfg.models.device)
    model = DualHeadNetworkPatternNet.from_config(cfg).to(device)

    batch_size = 8
    win_size = cfg.models.network_pattern.window_size
    x = torch.randn(batch_size, win_size, NUM_FEATURES, device=device)

    logits, x_hat, z_pool = model(x)
    assert logits.shape == (batch_size, NUM_PATTERN_CLASSES)
    assert x_hat.shape == (batch_size, win_size, NUM_FEATURES)
    assert z_pool.shape == (batch_size, cfg.models.network_pattern.latent_dim * 2)


def test_joint_loss_backprop_and_normal_only_recon() -> None:
    cfg = load_config()
    model = DualHeadNetworkPatternNet.from_config(cfg)
    x = torch.randn(6, cfg.models.network_pattern.window_size, NUM_FEATURES)
    targets = torch.tensor(
        [
            int(NetworkPatternClass.NORMAL_BASELINE),
            int(NetworkPatternClass.NORMAL_BASELINE),
            int(NetworkPatternClass.CARRIER_THROTTLING),
            int(NetworkPatternClass.PORT_SWEEP_ACTIVITY),
            int(NetworkPatternClass.ISP_GATEWAY_CONGESTION),
            int(NetworkPatternClass.BANDWIDTH_SATURATION),
        ],
        dtype=torch.long,
    )

    loss, metrics = model.compute_joint_loss(x, targets)
    assert loss.requires_grad
    assert metrics["cls_loss"] > 0.0
    assert metrics["recon_loss"] > 0.0

    loss.backward()
    grad_norms = [
        p.grad.norm().item() for p in model.parameters() if p.grad is not None
    ]
    assert len(grad_norms) > 0 and all(g >= 0.0 for g in grad_norms)


def test_anomaly_calibration_and_single_window_prediction() -> None:
    torch.manual_seed(42)
    cfg = load_config()
    model = DualHeadNetworkPatternNet.from_config(cfg)

    normal_batch = torch.randn(32, cfg.models.network_pattern.window_size, NUM_FEATURES) * 0.2
    mean_err, std_err = model.calibrate_anomaly_baseline(normal_batch)
    assert mean_err > 0.0 and std_err > 0.0
    assert bool(model.baseline_calibrated.item()) is True

    # Normal window should not spike massive anomaly Z-score
    normal_pred = model.predict_window(normal_batch[0], anomaly_z_threshold=3.5)
    assert normal_pred.is_unseen_anomaly is False

    # Inject an extreme outlier spike on feature #10 (`unexpected_port_delta`)
    spike_window = normal_batch[0].clone()
    spike_window[:, 10] = 25.0
    anomaly_pred = model.predict_window(spike_window, anomaly_z_threshold=3.0)
    assert anomaly_pred.is_unseen_anomaly is True
    top_feat_names = [name for name, _ in anomaly_pred.top_anomalous_features]
    assert "unexpected_port_delta" in top_feat_names
