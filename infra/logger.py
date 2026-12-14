"""
Unified Structured & Audit Logger (Python Runtime)
==================================================
Writes rotating JSON-Lines (`logs/system.jsonl`) and immutable-style security audit
events (`logs/audit.jsonl`) using the exact same field schema as `pkg/logger/logger.go`.

Shared JSON Schema (Python + Go):
  {
    "timestamp": "2026-12-14T00:58:00.123456Z",
    "level": "INFO",
    "service": "py-agent",
    "component": "config",
    "message": "Configuration initialized",
    "trace_id": "tr-9f81c2",
    "fields": { ... }
  }
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, Optional

from infra.config import AppConfig, load_config


class UnifiedJSONFormatter(logging.Formatter):
    """Formats Python log records into the cross-language JSONL schema."""

    def __init__(self, service_name: str) -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        level_name = "WARN" if record.levelname == "WARNING" else record.levelname
        payload: Dict[str, Any] = {
            "timestamp": ts,
            "level": level_name,
            "service": getattr(record, "service", self.service_name),
            "component": getattr(record, "component", record.name),
            "message": record.getMessage(),
        }
        trace_id = getattr(record, "trace_id", None)
        if trace_id:
            payload["trace_id"] = trace_id

        extra_fields = getattr(record, "fields", None)
        if extra_fields:
            payload["fields"] = extra_fields

        if record.exc_info:
            payload["error"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=False)


class ReadableConsoleFormatter(logging.Formatter):
    """Compact human-readable console formatter when format != 'json'."""

    def __init__(self, service_name: str) -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        level = "WARN" if record.levelname == "WARNING" else record.levelname
        comp = getattr(record, "component", record.name)
        fields = getattr(record, "fields", None)
        suffix = f" | {json.dumps(fields)}" if fields else ""
        return f"{ts} [{level:<5}] ({self.service_name}/{comp}) {record.getMessage()}{suffix}"


class ComponentLogger:
    """Ergonomic wrapper supporting structured `fields={...}` and `trace_id`."""

    def __init__(self, base_logger: logging.Logger, component: str, service: str) -> None:
        self._logger = base_logger
        self.component = component
        self.service = service

    def _emit(
        self,
        level: int,
        message: str,
        fields: Optional[Dict[str, Any]] = None,
        trace_id: Optional[str] = None,
        exc_info: bool = False,
    ) -> None:
        self._logger.log(
            level,
            message,
            exc_info=exc_info,
            extra={
                "component": self.component,
                "service": self.service,
                "fields": fields or {},
                "trace_id": trace_id,
            },
        )

    def debug(self, msg: str, fields: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> None:
        self._emit(logging.DEBUG, msg, fields, trace_id)

    def info(self, msg: str, fields: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> None:
        self._emit(logging.INFO, msg, fields, trace_id)

    def warn(self, msg: str, fields: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> None:
        self._emit(logging.WARNING, msg, fields, trace_id)

    def error(
        self,
        msg: str,
        fields: Optional[Dict[str, Any]] = None,
        trace_id: Optional[str] = None,
        exc_info: bool = False,
    ) -> None:
        self._emit(logging.ERROR, msg, fields, trace_id, exc_info=exc_info)


class AuditLogger:
    """
    Dedicated security & guardrail audit trail (`logs/audit.jsonl`).
    Records policy checks, terminal/Kali commands, VPN route changes, and approvals.
    """

    def __init__(self, audit_logger: logging.Logger, service: str) -> None:
        self._logger = audit_logger
        self.service = service

    def record(
        self,
        action: str,
        decision: str,
        actor: str = "agent",
        target: Optional[str] = None,
        risk_tier: str = "LOW",
        trace_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        fields: Dict[str, Any] = {
            "action": action,
            "decision": decision,  # "ALLOWED" | "BLOCKED" | "PENDING_APPROVAL"
            "actor": actor,
            "risk_tier": risk_tier,
        }
        if target:
            fields["target"] = target
        if details:
            fields["details"] = details

        self._logger.info(
            f"AUDIT {action} -> {decision}",
            extra={
                "component": "audit",
                "service": self.service,
                "fields": fields,
                "trace_id": trace_id,
            },
        )


_INITIALIZED = False
_ROOT_SYSTEM_LOGGER_NAME = "nra.system"
_ROOT_AUDIT_LOGGER_NAME = "nra.audit"


def _ensure_initialized(cfg: Optional[AppConfig] = None) -> AppConfig:
    global _INITIALIZED
    config = cfg or load_config()
    if _INITIALIZED:
        return config

    log_dir: Path = config.log_dir_path
    log_dir.mkdir(parents=True, exist_ok=True)

    service = config.runtime.python_service_name
    json_fmt = UnifiedJSONFormatter(service_name=service)
    console_fmt = (
        json_fmt if config.logging.format == "json" else ReadableConsoleFormatter(service_name=service)
    )

    # 1. System Logger
    sys_logger = logging.getLogger(_ROOT_SYSTEM_LOGGER_NAME)
    sys_logger.setLevel(getattr(logging, config.logging.level.upper(), logging.INFO))
    sys_logger.propagate = False
    sys_logger.handlers.clear()

    sys_file = RotatingFileHandler(
        log_dir / config.logging.system_log_file,
        maxBytes=config.logging.max_bytes,
        backupCount=config.logging.backup_count,
        encoding="utf-8",
    )
    sys_file.setFormatter(json_fmt)
    sys_logger.addHandler(sys_file)

    if config.logging.console_output:
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(console_fmt)
        sys_logger.addHandler(console)

    # 2. Dedicated Audit Logger (always JSONL on disk)
    aud_logger = logging.getLogger(_ROOT_AUDIT_LOGGER_NAME)
    aud_logger.setLevel(logging.INFO)
    aud_logger.propagate = False
    aud_logger.handlers.clear()

    aud_file = RotatingFileHandler(
        log_dir / config.logging.audit_log_file,
        maxBytes=config.logging.max_bytes,
        backupCount=config.logging.backup_count,
        encoding="utf-8",
    )
    aud_file.setFormatter(json_fmt)
    aud_logger.addHandler(aud_file)

    _INITIALIZED = True
    return config


def get_logger(component: str, cfg: Optional[AppConfig] = None) -> ComponentLogger:
    config = _ensure_initialized(cfg)
    return ComponentLogger(
        logging.getLogger(_ROOT_SYSTEM_LOGGER_NAME),
        component=component,
        service=config.runtime.python_service_name,
    )


def get_audit_logger(cfg: Optional[AppConfig] = None) -> AuditLogger:
    config = _ensure_initialized(cfg)
    return AuditLogger(
        logging.getLogger(_ROOT_AUDIT_LOGGER_NAME),
        service=config.runtime.python_service_name,
    )
