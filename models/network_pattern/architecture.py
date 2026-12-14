"""
Phase A.2 — Dual-Head Spatio-Temporal PyTorch Architecture (Model #2)
=====================================================================
Architecture Plane:
  Plane 2 (Cognitive / Neural Plane) — `models/network_pattern/architecture.py`

What This Neural Network Does:
  Consumes a standardized rolling network telemetry window `x` of shape `[B, T, F]`
  (Batch x Window_Size x 14_Features) and runs it through ONE shared Temporal GRU Encoder
  feeding TWO specialized output heads simultaneously:
    1. Unsupervised Autoencoder Decoder (`x_hat: [B, T, F]`):
       Trained ONLY to reconstruct `NORMAL_BASELINE` traffic. When an unseen anomaly hits
       your network (rogue device, strange port drift, abnormal burst), reconstruction error
       spikes, flagging `is_unseen_anomaly=True` and ranking which of the 14 metrics caused it!
    2. Supervised Pattern Classifier (`logits: [B, 8]`):
       Classifies known network states (`NORMAL_BASELINE`, `ISP_GATEWAY_CONGESTION`,
       `CARRIER_THROTTLING`, `NEW_NEARBY_DEVICE_SPIKE`, `UNEXPECTED_PORT_EXPOSURE`,
       `PORT_SWEEP_ACTIVITY`, `ROUTE_LOOP_OR_FLAP`, `BANDWIDTH_SATURATION`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F

from infra.config import AppConfig, NetworkPatternModelSettings
from models.network_pattern.schema import (
    FEATURE_NAMES,
    NUM_FEATURES,
    NUM_PATTERN_CLASSES,
    NetworkPatternClass,
)


def resolve_torch_device(requested: str = "auto") -> torch.device:
    """Resolves `'auto'` from `config/config.json` to CUDA (RTX 3050) when available, else CPU."""
    req = requested.strip().lower()
    if req == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    return torch.device(req)


@dataclass(frozen=True)
class PatternPrediction:
    """Structured diagnosis output emitted by Model #2 for the Agent / Operator."""

    predicted_class: NetworkPatternClass
    predicted_label: str
    confidence: float
    class_probabilities: Dict[str, float]
    reconstruction_error: float
    anomaly_z_score: float
    is_unseen_anomaly: bool
    top_anomalous_features: List[Tuple[str, float]]


class DualHeadNetworkPatternNet(nn.Module):
    """
    Spatio-Temporal GRU Encoder + Bottleneck Autoencoder + Pattern Classifier.
    Parameter footprint: ~25K parameters (< 5 MB VRAM on RTX 3050, < 1 ms inference).
    """

    def __init__(
        self,
        num_features: int = NUM_FEATURES,
        num_classes: int = NUM_PATTERN_CLASSES,
        hidden_dim: int = 64,
        latent_dim: int = 16,
        dropout: float = 0.15,
    ) -> None:
        super().__init__()
        self.num_features = num_features
        self.num_classes = num_classes
        self.hidden_dim = hidden_dim
        self.latent_dim = latent_dim

        # --- 1. Cross-Feature Spatial Mixer (per snapshot `[B, T, F] -> [B, T, H]`) ---
        self.input_proj = nn.Sequential(
            nn.Linear(num_features, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.GELU(),
            nn.Dropout(dropout),
        )

        # --- 2. Temporal Sequence Memory across T snapshots (`[B, T, H] -> [B, T, H]`) ---
        self.temporal_gru = nn.GRU(
            input_size=hidden_dim,
            hidden_size=hidden_dim,
            num_layers=1,
            batch_first=True,
        )

        # --- 3. Narrow Latent Bottleneck (`[B, T, H] -> [B, T, L]`) ---
        # Forces compression (e.g. 64 -> 16) so the Autoencoder cannot trivially copy input.
        self.to_latent = nn.Sequential(
            nn.Linear(hidden_dim, latent_dim),
            nn.LayerNorm(latent_dim),
            nn.GELU(),
        )

        # --- 4. Head A: Unsupervised Reconstruction Decoder (`[B, T, L] -> [B, T, F]`) ---
        self.recon_decoder = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_features),
        )

        # --- 5. Head B: Supervised Pattern Classifier (`[B, 2*L] -> [B, num_classes]`) ---
        # Concatenates final timestep latent `[B, L]` + temporal mean latent `[B, L]` -> `[B, 2*L]`
        self.classifier_head = nn.Sequential(
            nn.Linear(latent_dim * 2, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_classes),
        )

        # Buffers saved automatically inside `.pt` checkpoints (no gradients needed):
        # Used at inference time to compute how many std-devs above normal a window's error is.
        self.register_buffer("recon_mean", torch.tensor(0.0, dtype=torch.float32))
        self.register_buffer("recon_std", torch.tensor(1.0, dtype=torch.float32))
        self.register_buffer("baseline_calibrated", torch.tensor(False, dtype=torch.bool))

    @classmethod
    def from_config(cls, cfg: AppConfig) -> "DualHeadNetworkPatternNet":
        """Builds Model #2 directly from `config/config.json` hyperparameters."""
        hp: NetworkPatternModelSettings = cfg.models.network_pattern
        return cls(
            num_features=NUM_FEATURES,
            num_classes=NUM_PATTERN_CLASSES,
            hidden_dim=hp.hidden_dim,
            latent_dim=hp.latent_dim,
            dropout=hp.dropout,
        )

    def forward(
        self, x: torch.Tensor
    ) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """
        Forward pass.
        Args:
            x: FloatTensor of shape `[B, T, F]` (standardized telemetry windows).
        Returns:
            logits: `[B, num_classes]` raw pattern scores.
            x_hat:  `[B, T, F]` reconstructed window from bottleneck latent space.
            z_pool: `[B, 2 * latent_dim]` temporal embedding vector.
        """
        if x.ndim != 3 or x.size(-1) != self.num_features:
            raise ValueError(
                f"Expected 3D input `[B, T, {self.num_features}]`, got shape {tuple(x.shape)}"
            )

        h_in = self.input_proj(x)                # [B, T, H]
        h_seq, _ = self.temporal_gru(h_in)       # [B, T, H]
        z_seq = self.to_latent(h_seq)            # [B, T, L]

        # Head A: Reconstruct every timestep & feature
        x_hat = self.recon_decoder(z_seq)        # [B, T, F]

        # Pool temporal latent sequence: [last_step || mean_across_time]
        z_last = z_seq[:, -1, :]                 # [B, L]
        z_mean = z_seq.mean(dim=1)               # [B, L]
        z_pool = torch.cat([z_last, z_mean], dim=-1)  # [B, 2*L]

        # Head B: Classify pattern
        logits = self.classifier_head(z_pool)    # [B, C]
        return logits, x_hat, z_pool

    @staticmethod
    def per_sample_reconstruction_error(
        x: torch.Tensor, x_hat: torch.Tensor
    ) -> torch.Tensor:
        """Computes mean squared reconstruction error per window: `[B, T, F] -> [B]`."""
        return ((x - x_hat) ** 2).mean(dim=(1, 2))

    def compute_joint_loss(
        self,
        x: torch.Tensor,
        targets: torch.Tensor,
        cls_weight: float = 0.6,
        recon_weight: float = 0.4,
    ) -> Tuple[torch.Tensor, Dict[str, float]]:
        """
        Joint Multi-Task Loss:
          1. Classification Cross-Entropy across ALL samples in the batch.
          2. Reconstruction MSE ONLY across `NORMAL_BASELINE` samples (`targets == 0`)!
             (If an autoencoder also learns to reconstruct attacks/faults accurately,
              it stops flagging faults via high reconstruction error!)
        """
        logits, x_hat, _ = self.forward(x)
        cls_loss = F.cross_entropy(logits, targets)

        normal_mask = targets == int(NetworkPatternClass.NORMAL_BASELINE)
        if normal_mask.any():
            recon_loss = F.mse_loss(x_hat[normal_mask], x[normal_mask])
        else:
            recon_loss = torch.zeros((), device=x.device, dtype=x.dtype)

        total_loss = (cls_weight * cls_loss) + (recon_weight * recon_loss)
        metrics = {
            "total_loss": float(total_loss.detach().item()),
            "cls_loss": float(cls_loss.detach().item()),
            "recon_loss": float(recon_loss.detach().item()),
        }
        return total_loss, metrics

    @torch.no_grad()
    def calibrate_anomaly_baseline(self, normal_windows: torch.Tensor) -> Tuple[float, float]:
        """
        Fits `recon_mean` and `recon_std` on clean `NORMAL_BASELINE` validation windows
        so anomaly Z-scores (`(err - mean) / std`) are statistically calibrated.
        """
        was_training = self.training
        self.eval()
        _, x_hat, _ = self.forward(normal_windows)
        errors = self.per_sample_reconstruction_error(normal_windows, x_hat)
        mean_val = errors.mean()
        std_val = errors.std(unbiased=False).clamp_min(1e-6)

        self.recon_mean.copy_(mean_val)
        self.recon_std.copy_(std_val)
        self.baseline_calibrated.copy_(torch.tensor(True))
        if was_training:
            self.train()
        return float(mean_val.item()), float(std_val.item())

    @torch.no_grad()
    def predict_window(
        self,
        standardized_window: torch.Tensor,
        anomaly_z_threshold: float = 3.0,
        top_k_features: int = 3,
    ) -> PatternPrediction:
        """
        Runs single-window live inference (`[T, F]` or `[1, T, F]`) and explains WHICH
        exact network features deviated most from expected baseline behavior.
        """
        self.eval()
        x = (
            standardized_window.unsqueeze(0)
            if standardized_window.ndim == 2
            else standardized_window
        )
        logits, x_hat, _ = self.forward(x)

        probs = F.softmax(logits[0], dim=-1)
        best_idx = int(probs.argmax().item())
        pred_cls = NetworkPatternClass(best_idx)
        confidence = float(probs[best_idx].item())

        class_probs = {
            cls_member.name: round(float(probs[int(cls_member)].item()), 4)
            for cls_member in NetworkPatternClass
        }

        recon_err = float(self.per_sample_reconstruction_error(x, x_hat)[0].item())
        z_score = float(
            ((recon_err - float(self.recon_mean.item())) / float(self.recon_std.item()))
        )
        is_anomaly = z_score >= anomaly_z_threshold

        # Per-feature MSE across the T snapshots -> identifies the exact culprit signals!
        feat_errors = ((x[0] - x_hat[0]) ** 2).mean(dim=0)  # [F]
        ranked_indices = torch.argsort(feat_errors, descending=True)[:top_k_features]
        culprits = [
            (FEATURE_NAMES[int(idx)], round(float(feat_errors[int(idx)].item()), 4))
            for idx in ranked_indices
        ]

        return PatternPrediction(
            predicted_class=pred_cls,
            predicted_label=pred_cls.name,
            confidence=round(confidence, 4),
            class_probabilities=class_probs,
            reconstruction_error=round(recon_err, 6),
            anomaly_z_score=round(z_score, 3),
            is_unseen_anomaly=is_anomaly,
            top_anomalous_features=culprits,
        )
