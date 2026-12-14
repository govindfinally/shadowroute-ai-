"""
Unified Configuration Loader (Python Runtime)
=============================================
Reads `config/config.json` and applies `.env` / `NRA_*` environment variable overrides.
Mirrors `pkg/config/config.go` so Python (AI Agent/Training) and Go (VPN/Networking Core)
share a single source of truth.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


def find_workspace_root(start: Optional[Path] = None) -> Path:
    """Locates the repository root containing `config/config.json`."""
    current = (start or Path(__file__)).resolve()
    if current.is_file():
        current = current.parent
    for candidate in [current, *current.parents]:
        if (candidate / "config" / "config.json").exists():
            return candidate
    return Path(__file__).resolve().parent.parent


def _load_dotenv(dotenv_path: Path) -> Dict[str, str]:
    """Lightweight `.env` parser using Python stdlib (no third-party install needed)."""
    values: Dict[str, str] = {}
    if not dotenv_path.exists():
        return values
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip("'\"")
    return values


@dataclass
class ProjectSettings:
    name: str = "network-routing-agent"
    environment: str = "development"
    version: str = "0.1.0"


@dataclass
class LoggingSettings:
    level: str = "INFO"
    format: str = "json"
    console_output: bool = True
    log_dir: str = "logs"
    system_log_file: str = "system.jsonl"
    audit_log_file: str = "audit.jsonl"
    max_bytes: int = 10_485_760
    backup_count: int = 5


@dataclass
class NetworkScopeSettings:
    authorized_cidrs: List[str] = field(
        default_factory=lambda: ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    )
    protected_ports: List[int] = field(default_factory=lambda: [22, 51820])
    restricted_ports: List[int] = field(default_factory=lambda: [25, 137, 138, 139, 445])
    default_command_timeout_sec: int = 15


@dataclass
class RuntimeSettings:
    python_service_name: str = "py-agent"
    go_service_name: str = "go-netcore"
    plugins_dir: str = "plugins"
    kali_container_name: str = "nra-kali-sandbox"
    require_human_approval_for_mutations: bool = True


@dataclass
class NetworkPatternModelSettings:
    window_size: int = 6
    hidden_dim: int = 64
    latent_dim: int = 16
    dropout: float = 0.15
    learning_rate: float = 0.001
    weight_decay: float = 0.0001
    batch_size: int = 64
    epochs: int = 35
    recon_loss_weight: float = 0.4
    cls_loss_weight: float = 0.6
    anomaly_z_threshold: float = 3.0


@dataclass
class ModelsSettings:
    device: str = "auto"
    checkpoints_dir: str = "models/checkpoints"
    network_pattern: NetworkPatternModelSettings = field(
        default_factory=NetworkPatternModelSettings
    )


@dataclass
class AppConfig:
    root_dir: Path
    project: ProjectSettings
    logging: LoggingSettings
    network_scope: NetworkScopeSettings
    runtime: RuntimeSettings
    models: ModelsSettings = field(default_factory=ModelsSettings)

    @property
    def checkpoints_dir_path(self) -> Path:
        path = Path(self.models.checkpoints_dir)
        return path if path.is_absolute() else (self.root_dir / path)

    @property
    def log_dir_path(self) -> Path:
        path = Path(self.logging.log_dir)
        return path if path.is_absolute() else (self.root_dir / path)

    @property
    def plugins_dir_path(self) -> Path:
        path = Path(self.runtime.plugins_dir)
        return path if path.is_absolute() else (self.root_dir / path)


def load_config(config_path: Optional[Path] = None) -> AppConfig:
    """Loads `config/config.json` and merges `.env` + `os.environ` overrides."""
    root = find_workspace_root(config_path)
    cfg_file = config_path or (root / "config" / "config.json")
    raw = json.loads(cfg_file.read_text(encoding="utf-8")) if cfg_file.exists() else {}

    dotenv_vars = _load_dotenv(root / ".env")

    def env_get(key: str) -> Optional[str]:
        return os.environ.get(key, dotenv_vars.get(key))

    project = ProjectSettings(**raw.get("project", {}))
    logging_cfg = LoggingSettings(**raw.get("logging", {}))
    scope_cfg = NetworkScopeSettings(**raw.get("network_scope", {}))
    runtime_cfg = RuntimeSettings(**raw.get("runtime", {}))

    raw_models = dict(raw.get("models", {}))
    raw_net_pat = raw_models.pop("network_pattern", {})
    models_cfg = ModelsSettings(
        **raw_models,
        network_pattern=NetworkPatternModelSettings(**raw_net_pat),
    )

    if val := env_get("NRA_ENV"):
        project.environment = val
    if val := env_get("NRA_LOG_LEVEL"):
        logging_cfg.level = val.upper()
    if val := env_get("NRA_LOG_FORMAT"):
        logging_cfg.format = val.lower()
    if val := env_get("NRA_LOG_DIR"):
        logging_cfg.log_dir = val
    if val := env_get("NRA_KALI_CONTAINER"):
        runtime_cfg.kali_container_name = val
    if val := env_get("NRA_REQUIRE_APPROVAL"):
        runtime_cfg.require_human_approval_for_mutations = val.lower() in {"1", "true", "yes"}

    if val := env_get("NRA_MODEL_DEVICE"):
        models_cfg.device = val.lower()

    return AppConfig(
        root_dir=root,
        project=project,
        logging=logging_cfg,
        network_scope=scope_cfg,
        runtime=runtime_cfg,
        models=models_cfg,
    )
