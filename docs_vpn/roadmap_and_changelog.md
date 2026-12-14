# VPN Development Roadmap & Changelog

> **Rule:** Update this document after every completed phase or architectural change.

---

## Roadmap

### Phase 1: Cryptography, Identity & Wire Framing *(COMPLETE)*
- [x] VPN documentation initialized in `docs_vpn/`
- [x] Binary wire framing (`vpn/protocol.py`)
- [x] Core crypto module (`vpn/crypto.py` — Ed25519, X25519, HKDF-SHA256, ChaCha20-Poly1305)
- [x] Keygen CLI (`vpn/keygen.py`) & Phase 1 unit tests

### Phase 2: Chameleon Transport & Encrypted Client/Server Tunnel *(COMPLETE)*
- [x] Chameleon pluggable transport layer (`vpn/transport.py` — `tcp` raw + RFC 6455 `ws` carrier)
- [x] Mutual Ed25519 + X25519 PFS handshake (`vpn/handshake.py` — allowlist + anti-MITM + replay binding)
- [x] Encrypted Exit/Relay `VPNServer` & `VPNClient` (`vpn/tunnel.py` — RTT ping, TCP forwarding, live morphing)
- [x] End-to-end automated tests (`tests/test_phase2_tunnel.py`)

### Phase 3: Ephemeral Micro-Tunnels, Scoped Gateway & Kill Switch *(COMPLETE)*
- [x] Ephemeral Lease Manager (`vpn/lease.py` — 256-bit tokens, constant-time auth, TTL expiry, wildcard target allowlist, revocation)
- [x] Authenticated Local SOCKS5 + HTTP CONNECT Gateway (`vpn/gateway.py` — loopback-only, rejects anonymous apps, live byte accounting)
- [x] Fail-Closed Kill Switch (manual cutoff + zero fallback when VPN Exit Node is down)
- [x] End-to-end automated tests (`tests/test_phase3_lease_and_gateway.py`)

### Phase 4: Intent-Driven Multi-Path, Multi-Hop & Telemetry API *(COMPLETE)*
- [x] Multi-node registry & concurrent live RTT/health probing (`vpn/router.py`)
- [x] True 2-hop Onion `MULTI_HOP` (`TunnelCarrierChannel`: `Client -> Relay -> Exit -> Target`)
- [x] Intent routing (`FAST`, `GEO:<REGION>`, `RESILIENT` auto-failover, `MULTI_HOP`)
- [x] Local Bearer-authenticated Control & Telemetry API (`vpn/control_api.py`)
- [x] End-to-end automated tests (`tests/test_phase4_router_and_api.py` — `24/24` total suite passing)

---

## Changelog
- **2026-12-14 (Phase 1 Complete):** Implemented `vpn/crypto.py`, `vpn/protocol.py`, `vpn/keygen.py`, and Phase 1 tests (`9/9` passing).
- **2026-12-14 (Phase 2 Complete):** Implemented Chameleon pluggable transports (`vpn/transport.py`), mutual Ed25519+X25519 handshake (`vpn/handshake.py`), encrypted server/client tunnel with TCP forwarding & live transport morphing (`vpn/tunnel.py`), and Phase 2 tests (`18/18` passing).
- **2026-12-14 (Phase 3 Complete):** Implemented Ephemeral Micro-Tunnel Lease Manager (`vpn/lease.py`), Authenticated Local SOCKS5 + HTTP CONNECT Gateway with Fail-Closed Kill Switch (`vpn/gateway.py`), and Phase 3 tests (`21/21` passing).
- **2026-12-14 (Phase 4 Complete):** Implemented Intent Router, live RTT probing, auto-failover, true 2-hop Onion Multi-Hop (`vpn/router.py`), Bearer-authenticated Control & Telemetry API (`vpn/control_api.py`), and Phase 4 tests (`24/24` passing). Updated all `docs_vpn/` specifications.
- **2026-12-14 (Operator CLI Ready):** Added `vpn/cli.py` (`init`, `server`, `client`, `local-up`), CLI tests (`26/26` passing), and `docs_vpn/usage_guide.md` for local, LAN, and VPS deployment.
- **2026-12-14 (Phase 5 Complete — 1-Click GUI & Agent SDK):** Added Windows 1-Click System Proxy + `OneClickUserBridge` (`vpn/system_proxy.py`), 1-Click Desktop GUI (`vpn/gui.py` via `python -m vpn.cli gui`), and async Python Agent SDK (`vpn/agent_sdk.py`). Updated `docs_vpn/`.
- **2026-12-14 (Phase 6 Complete — Optional 1-Hour Auto-Hop IP Rotator):** Added `vpn/rotator.py`, `configs/exit_nodes.example.json`, Control API rotation endpoints (`/rotation`, `/rotate-now`), Agent SDK rotation helpers, GUI 1-hour auto-hop checkbox + "Hop IP Now" button, and Phase 6 tests (`30/30` passing). Updated `docs_vpn/`.
- **2026-12-14 (VPS Deployment Kit):** Added zero-logging hardened Ubuntu/Debian deployer (`scripts/deploy_exit_node.sh`), public-only allowlist exporter (`scripts/export_public_keys.py`), and `docs_vpn/deploy_vps.md`.
