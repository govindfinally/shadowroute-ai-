# Architecture Decision Records (ADRs)

All major architectural, tooling, security, and ML design choices are recorded here chronologically.

---

## ADR-001: Dual Python + Go Runtime Stack
- **Date:** 2026-12-14
- **Status:** Accepted
- **Context:** The platform combines custom neural network training/agentic reasoning with custom high-performance VPNs and low-level network routing tools.
- **Decision:** Use **Python 3.11** (isolated in `.venv`) for AI agent orchestration, PyTorch model training, and policy verification, and **Golang** (`go.mod`) for custom VPNs, network daemons, and compiled CLI tooling.
- **Consequences:** Each language operates in its strongest domain; requires a shared configuration file (`config/config.json`) and identical JSONL logging schema so both runtimes behave as one cohesive system.

---

## ADR-002: Zero-Dependency Shared JSON Config & Dual-Stream JSONL Logging
- **Date:** 2026-12-14
- **Status:** Accepted
- **Context:** Python and Go components must share authorized CIDRs, protected ports, timeout limits, and log pipelines without fragile cross-language serialization dependencies.
- **Decision:** Standardize on `config/config.json` + `.env` (`NRA_*`) overrides implemented with pure standard libraries in both languages (`infra/config.py` and `pkg/config/config.go`), and emit size-rotated JSON-Lines into two distinct streams: `logs/system.jsonl` (operational) and `logs/audit.jsonl` (security/action audit).
- **Consequences:** Zero external package bloat for core config/logging, instant correlation via `trace_id`, and clean separation of security audit records from routine debug logs.

---

## ADR-003: Local Open-Weights + Custom PyTorch Models Sized for 6 GB VRAM
- **Date:** 2026-12-14
- **Status:** Accepted
- **Context:** Host hardware has an NVIDIA RTX 3050 Laptop GPU (6 GB VRAM) and 16 GB RAM, and the operator requires full ownership over weights, rules, training, and guardrails.
- **Decision:** Split neural intelligence into lightweight from-scratch PyTorch specialist models (Task-Type/Risk classification & traffic analysis) plus a 4-bit quantized 3B–4B open-weights reasoning model fine-tuned via QLoRA/DPO, enhanced at runtime with a deterministic verifier self-correction loop.
- **Consequences:** Fits comfortably inside ~3.5 GB VRAM completely offline while achieving high domain reliability through structured context slicing and verifier feedback.

---

## ADR-004: Zero-Trust Scoped Terminal & Containerized Kali Execution
- **Date:** 2026-12-14
- **Status:** Accepted
- **Context:** The agent requires Linux/Kali networking utilities (`ip`, `mtr`, `ss`, `nft`, `tshark`) alongside custom VPNs without risking the Windows host OS or permitting unsafe/out-of-scope execution.
- **Decision:** Run Linux diagnostics inside a lightweight headless Docker Kali container (`nra-kali-sandbox`), invoke tools strictly with `shell=False` argument arrays, enforce CIDR allowlists (`authorized_cidrs`) and port protection rules deterministically before execution, and require human approval for state-mutating (`HIGH` risk) operations.
- **Consequences:** Saves 4–7 GB RAM compared to a full VM, isolates the host OS, and prevents prompt-injection or model hallucinations from running arbitrary shell chains or touching unauthorized networks.

---

## ADR-005: Non-Consecutive Periodic Documentation Synchronization
- **Date:** 2026-12-14
- **Status:** Accepted
- **Context:** Living documents (`README.md`, `docs/ARCHITECTURE.md`, `docs/DECISIONS.md`, `docs/UPDATES.md`) must stay accurate at regular intervals as tools, VPNs, and agent modules evolve, without generating noisy back-to-back empty updates, while keeping VPN specifications cleanly separated in `docs_vpn/`.
- **Decision:** Separate platform/agent living docs (`docs/`) from VPN protocol specifications (`docs_vpn/`), and maintain a workspace fingerprint state (`docs/.doc_sync_state.json`, git-ignored). On each scheduled documentation check, compare the SHA-256 hashes of non-summary project files against the last documented snapshot and **skip writing** whenever no workspace changes occurred since the previous update.
- **Consequences:** Guarantees clean, high-signal engineering history with zero consecutive no-op entries.
