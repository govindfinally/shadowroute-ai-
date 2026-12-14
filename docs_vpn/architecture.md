# Agent-Native Hybrid VPN — Architecture

> **Status:** Complete (Phases 1–4 Implemented & Verified — 24/24 Tests Passing)  
> **Scope:** Standalone, programmable VPN engine ready to be consumed by both an autonomous Network Routing Agent and a human Operator CLI Tool.

---

## 1. Design Philosophy
1. **Chameleon Pluggable Transport (Layer 1):** Decouples encryption/identity from the outer carrier so the tunnel hot-swaps between fast raw TCP (`tcp`) and firewall-friendly RFC 6455 WebSocket (`ws`).
2. **Ephemeral Micro-Tunnels & Capability Leases (Layer 2):** Short-lived cryptographic leases with TTL, ephemeral X25519 keys (PFS), wildcard target allowlists, per-lease 256-bit auth tokens, and fail-closed kill switch.
3. **Intent-Driven Multi-Path & Onion Multi-Hop Routing (Layer 3):** Direct exit (`FAST`), regional pinning (`GEO:<REGION>`), automatic failover (`RESILIENT`), and true 2-hop double-encrypted onion chaining (`MULTI_HOP`: Client -> Relay -> Exit -> Target).
4. **Closed-Loop Control & Telemetry Plane (Layer 4):** Loopback-only, Bearer-authenticated HTTP/JSON API exposing live RTT/health telemetry, lease issuance/revocation, and emergency kill switch controls.

---

## 2. Component Breakdown (`vpn/`)
| Module | Responsibility | Status |
| :--- | :--- | :--- |
| `vpn/crypto.py` | Ed25519 identity + signing, X25519 ECDH, HKDF-SHA256, ChaCha20-Poly1305 AEAD | **Done (Phase 1)** |
| `vpn/protocol.py` | Length-prefixed binary wire framing & message types | **Done (Phase 1)** |
| `vpn/keygen.py` | Identity keypair generation & storage utility | **Done (Phase 1)** |
| `vpn/transport.py` | Chameleon pluggable transport layer (`tcp` raw framing + RFC 6455 `ws` carrier) | **Done (Phase 2)** |
| `vpn/handshake.py` | Mutual Ed25519 allowlist auth + anti-MITM + X25519 PFS + `SecureSession` AEAD | **Done (Phase 2)** |
| `vpn/tunnel.py` | Encrypted Exit/Relay `VPNServer` & `VPNClient` (RTT ping, TCP forwarding, live morph) | **Done (Phase 2)** |
| `vpn/lease.py` | Ephemeral Micro-Tunnel leases, TTL expiry, wildcard target scoping, token revocation | **Done (Phase 3)** |
| `vpn/gateway.py` | Authenticated loopback SOCKS5 + HTTP CONNECT gateway with Fail-Closed Kill Switch | **Done (Phase 3)** |
| `vpn/router.py` | Multi-node telemetry probing, `FAST`/`GEO`/`RESILIENT` failover, true 2-hop Onion `MULTI_HOP` | **Done (Phase 4)** |
| `vpn/control_api.py` | Bearer-authenticated loopback Control & Telemetry HTTP/JSON API | **Done (Phase 4)** |
| `vpn/cli.py` | Operator & Network Runner CLI (`init`, `server`, `client`, `local-up`, `gui`) | **Done (Phase 5)** |
| `vpn/system_proxy.py` | Safe Windows HKCU 1-Click System Proxy + `OneClickUserBridge` (zero Admin) | **Done (Phase 5)** |
| `vpn/agent_sdk.py` | Zero-dependency async Python SDK (`AgentVPNClient` + `micro_tunnel` context) | **Done (Phase 5)** |
| `vpn/gui.py` | 1-Click Desktop Control App (`tkinter`, Connect/Disconnect, Kill Switch, Auto-Hop, API Token) | **Done (Phase 5–6)** |
| `vpn/rotator.py` | Optional periodic Exit IP Auto-Hop engine (default 1h) + `configs/exit_nodes.json` pool loader | **Done (Phase 6)** |
