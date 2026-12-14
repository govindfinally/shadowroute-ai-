"""Safely export ONLY public keys (no private keys!) for uploading to remote VPS nodes.

Usage:
    .venv\\Scripts\\python.exe scripts/export_public_keys.py

Outputs sanitized JSON files into `configs/public_allowlist/` containing ONLY
`role` and `public_key_b64` — safe to `scp` to any remote Relay/Exit VPS.
"""

from __future__ import annotations

import json
from pathlib import Path

from vpn.cli import init_identities
from vpn.keygen import KEYS_DIR

OUT_DIR = Path("configs/public_allowlist")


def export_public_only(
    keys_dir: Path = KEYS_DIR, out_dir: Path = OUT_DIR
) -> list[Path]:
    init_identities(keys_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    exported: list[Path] = []
    for role in ("user", "agent"):
        src = json.loads((keys_dir / f"{role}.key.json").read_text(encoding="utf-8"))
        sanitized = {
            "role": src["role"],
            "public_key_b64": src["public_key_b64"],
        }
        dest = out_dir / f"{role}.key.json"
        dest.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
        exported.append(dest)
    return exported


if __name__ == "__main__":
    files = export_public_only()
    print("Exported PUBLIC-ONLY allowlist keys (zero private keys included):")
    for f in files:
        print(f"  -> {f}")
