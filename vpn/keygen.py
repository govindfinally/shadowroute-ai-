"""Utility CLI to generate and save Ed25519 identity keys for VPN peers.

Usage:
    .venv\\Scripts\\python.exe -m vpn.keygen server
    .venv\\Scripts\\python.exe -m vpn.keygen agent
    .venv\\Scripts\\python.exe -m vpn.keygen user
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from vpn.crypto import generate_identity_keypair

KEYS_DIR = Path("configs/keys")


def create_identity(role: str, out_dir: Path = KEYS_DIR) -> Path:
    """Generate an Ed25519 keypair for `role` and save it as JSON under `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    kp = generate_identity_keypair()

    key_file = out_dir / f"{role}.key.json"
    payload = {
        "role": role,
        "public_key_b64": base64.b64encode(kp.public_bytes).decode("ascii"),
        "private_key_b64": base64.b64encode(kp.private_bytes).decode("ascii"),
    }
    key_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return key_file


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m vpn.keygen <role_name>")
        sys.exit(1)
    path = create_identity(sys.argv[1])
    print(f"Generated identity keypair -> {path}")

