# System Architecture

## 1. Design Philosophy
1. **100% Owner-Controlled Intelligence:** Local open-weights reasoning model (3B–4B quantized + custom QLoRA adapters) paired with from-scratch PyTorch classifiers/analyzers sized to fit comfortably within **6 GB VRAM** (RTX 3050 Laptop GPU) and **16 GB System RAM**.
2. **Defense-in-Depth Guardrails:** Deterministic code sits **before and after** every model invocation. No neural network output directly touches a shell, route table, VPN tunnel, or firewall without passing CIDR scope checks, port protection rules, and risk-tier approval gates.
3. **Polyglot Performance (Python + Go):**
   - **Python** handles model training, tokenization, structured state reasoning, and guardrail orchestration.
   - **Go** powers high-concurrency VPN tunnels, custom networking daemons, and fast CLI tools that expose clean JSON/CLI interfaces to the agent.
4. **Zero-Retrain Hot-Pluggable Tools & VPNs:** Custom VPNs, Go binaries, Python utilities, and Kali Linux diagnostics plug into the agent via declarative manifests so new capabilities become usable immediately without retraining model weights.

---

## 2. Layered Architecture

```mermaid
flowchart TD
    Input["Operator Prompt / Telemetry / Server State"] --> InGuard["Layer 1: Input & CIDR Scope Guardrail"]
    InGuard --> Router["Layer 2: PyTorch Task-Type & Risk Classifier"]
    Router --> Context["Layer 3: Structured World-State Slicer (Provider + Server + VPN + Firewall)"]
    Context --> Brain["Layer 4: Local Reasoning SLM (Open-Weights + Custom QLoRA)"]
    Brain --> Gate["Layer 5: Deterministic Policy & Firewall Gatekeeper"]
    Gate -->|Approved / Low-Risk Read-Only| Exec["Layer 6: Hot-Pluggable Execution Drivers"]
    Gate -->|Rule Violation| SelfCorrect["Verifier Feedback / Hard Reject"]
    SelfCorrect --> Brain
    Exec --> GoTools["Go Net Tools & Agent-Native VPN SDK (vpn/agent_sdk.py, Rotator, Leases & Intent Router)"]
    Exec --> Kali["Isolated Docker Kali Diagnostic Sandbox"]
    Exec --> PyTools["Python Analyzers & Parsers"]
    InGuard -.-> Audit["Unified JSONL Logger (logs/system.jsonl & logs/audit.jsonl)"]
    Gate -.-> Audit
    Exec -.-> Audit
```

---

## 3. Shared Observability & Configuration Plane
To prevent configuration drift between Python and Go components:
- **Single Config Contract (`config/config.json`):** Defines `project`, `logging`, `network_scope` (`authorized_cidrs`, `protected_ports`, `restricted_ports`), and `runtime` settings, overridden consistently via `.env` / `NRA_*` variables in both `infra/config.py` and `pkg/config/config.go`.
- **Unified JSON-Lines Telemetry (`logs/`):**
  - `logs/system.jsonl` — Interleaved operational events from `py-agent` and `go-netcore` using an identical JSON schema (`timestamp`, `level`, `service`, `component`, `message`, `trace_id`, `fields`).
  - `logs/audit.jsonl` — Dedicated audit stream recording every policy check, target IP/CIDR verification, VPN state transition, and terminal execution decision (`ALLOWED`, `BLOCKED`, `PENDING_APPROVAL`).

---

## 4. Hardware Budget Allocation (Target Host)
- **CPU:** AMD Ryzen 7 7840HS (8C/16T) — Go VPN/packet concurrency, deterministic parsers, Guardrail engine.
- **GPU:** NVIDIA GeForce RTX 3050 (6,144 MiB VRAM) — ~2.3–2.8 GB for 4-bit Reasoning SLM + ~0.5–1.0 GB for custom PyTorch classifiers/analyzers, leaving >2 GB VRAM safety margin.
- **RAM:** 16 GB System RAM — Headless Docker Kali container (~100 MB) instead of heavy full-OS hypervisor VMs.
