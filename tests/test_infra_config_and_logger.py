"""Automated tests for shared Python configuration, structured/audit loggers, and doc-sync guard."""

from __future__ import annotations

import json
from pathlib import Path

from infra.config import AppConfig, load_config
from infra.doc_sync_guard import aggregate_hash, scan_workspace
from infra.logger import get_audit_logger, get_logger


def test_load_config_defaults_and_paths() -> None:
    cfg: AppConfig = load_config()
    assert cfg.project.name == "network-routing-agent"
    assert "10.0.0.0/8" in cfg.network_scope.authorized_cidrs
    assert 22 in cfg.network_scope.protected_ports
    assert cfg.log_dir_path.is_absolute()


def test_env_override_applies(monkeypatch: "object") -> None:
    monkeypatch.setenv("NRA_LOG_LEVEL", "debug")
    monkeypatch.setenv("NRA_REQUIRE_APPROVAL", "false")
    cfg = load_config()
    assert cfg.logging.level == "DEBUG"
    assert cfg.runtime.require_human_approval_for_mutations is False


def test_unified_jsonl_and_audit_loggers(tmp_path: Path, monkeypatch: "object") -> None:
    import infra.logger as logger_mod

    monkeypatch.setattr(logger_mod, "_INITIALIZED", False)
    monkeypatch.setenv("NRA_LOG_DIR", str(tmp_path))

    cfg = load_config()
    log = get_logger("unit_test_comp", cfg)
    audit = get_audit_logger(cfg)

    log.info("Route table parsed", fields={"routes": 4}, trace_id="tr-unit-01")
    audit.record(
        action="FIREWALL_RULE_CHECK",
        decision="ALLOWED",
        actor="pytest",
        target="10.0.0.5",
        risk_tier="LOW",
        trace_id="tr-unit-01",
    )

    sys_lines = (tmp_path / cfg.logging.system_log_file).read_text(encoding="utf-8").strip().splitlines()
    aud_lines = (tmp_path / cfg.logging.audit_log_file).read_text(encoding="utf-8").strip().splitlines()

    assert len(sys_lines) >= 1
    assert len(aud_lines) >= 1

    sys_obj = json.loads(sys_lines[-1])
    aud_obj = json.loads(aud_lines[-1])

    assert sys_obj["service"] == "py-agent"
    assert sys_obj["component"] == "unit_test_comp"
    assert sys_obj["trace_id"] == "tr-unit-01"
    assert sys_obj["fields"]["routes"] == 4

    assert aud_obj["component"] == "audit"
    assert aud_obj["fields"]["decision"] == "ALLOWED"
    assert aud_obj["fields"]["target"] == "10.0.0.5"

    # Reset singleton for clean subsequent runs
    monkeypatch.setattr(logger_mod, "_INITIALIZED", False)


def test_doc_sync_fingerprint_deterministic() -> None:
    cfg = load_config()
    snap1 = aggregate_hash(scan_workspace(cfg.root_dir))
    snap2 = aggregate_hash(scan_workspace(cfg.root_dir))
    assert snap1 == snap2
    assert len(snap1) == 64
