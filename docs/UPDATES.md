# Engineering Updates Log

> **Update Policy:** Updated at regular intervals **only** when non-documentation workspace files (code, configs, tools, VPNs, tests, or dependencies) have changed since the prior entry — never consecutively without intervening project changes.

---

## [2026-12-14 01:00 IST] — Foundation: Dual Runtime, Config, Loggers & Living Docs
- **Python Setup:** Initialized local Python 3.11 virtual environment (`.venv`) and dependency baseline (`requirements.txt`).
- **Golang Setup:** Provisioned Go toolchain and initialized root Go module (`go.mod` -> `network_routing_agent`).
- **Unified Configuration:** Created [`config/config.json`](../config/config.json) and [`.env.example`](../.env.example) with matching standard-library loaders in Python ([`infra/config.py`](../infra/config.py)) and Go ([`pkg/config/config.go`](../pkg/config/config.go)).
- **Structured & Audit Logging:** Implemented size-rotating JSONL operational (`logs/system.jsonl`) and security audit (`logs/audit.jsonl`) loggers in both Python ([`infra/logger.py`](../infra/logger.py)) and Go ([`pkg/logger/logger.go`](../pkg/logger/logger.go)) with `trace_id` correlation.
- **Documentation Suite:** Established [`README.md`](../README.md), [`docs/ARCHITECTURE.md`](ARCHITECTURE.md), [`docs/DECISIONS.md`](DECISIONS.md) (ADR-001 through ADR-005), and separated platform docs ([`docs/`](.)) from latest Phase 2 VPN specifications ([`docs_vpn/`](../docs_vpn)) with all duplicate `doc/` / `doc_vpn/` directories removed.

---

## [2026-12-14 01:41 IST] — Scheduled Sync: Agent-Native Hybrid VPN Phases 1–4 & Key Hygiene
- **VPN Fabric Complete (`vpn/`):** Synced repository docs with completed VPN modules: Chameleon `tcp`/`ws` transports (`vpn/transport.py`), mutual Ed25519+X25519 PFS handshake (`vpn/handshake.py`), encrypted client/server tunnel (`vpn/tunnel.py`), ephemeral Micro-Tunnel leases (`vpn/lease.py`), authenticated loopback SOCKS5/CONNECT gateway with fail-closed kill switch (`vpn/gateway.py`), multi-hop/intent router (`vpn/router.py`), Bearer-authenticated Control & Telemetry API (`vpn/control_api.py`), and operator CLI (`vpn/cli.py`).
- **VPN Documentation Separation (`docs_vpn/`):** Verified clean separation between platform docs (`docs/`) and VPN specifications (`docs_vpn/`, including `usage_guide.md`).
- **Secret Hygiene:** Added `configs/keys/` and `*.key.json` to `.gitignore` and excluded key material from `infra/doc_sync_guard.py` fingerprinting.

---

## [2026-12-14 02:11 IST] — Scheduled Sync: VPN Phases 5–6 (Agent SDK, 1-Click GUI & Auto-Hop Rotator)
- **Agent VPN SDK (`vpn/agent_sdk.py`):** Synced platform docs with `AgentVPNClient` (`micro_tunnel()` async context manager emitting scoped `http_proxy_url` / `socks5_url` credentials for MCP & agent tools).
- **Operator UX & IP Rotation (`vpn/gui.py`, `vpn/system_proxy.py`, `vpn/rotator.py`):** Recorded completion of Phase 5 1-Click Desktop GUI / System Proxy bridge and Phase 6 scheduled/on-demand exit-node IP rotator (`configs/exit_nodes.example.json`, `/rotation`, `/rotate-now`).
