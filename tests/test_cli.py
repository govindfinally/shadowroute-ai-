"""Unit tests for the VPN Operator CLI helpers."""

from __future__ import annotations

from pathlib import Path

from vpn.cli import build_parser, init_identities, load_keypair, load_public_key


def test_cli_init_and_key_loading(tmp_path: Path):
    paths = init_identities(keys_dir=tmp_path)
    assert set(paths.keys()) == {"server", "agent", "user"}

    for role in ("server", "agent", "user"):
        kp = load_keypair(role, keys_dir=tmp_path)
        pub = load_public_key(role, keys_dir=tmp_path)
        assert len(kp.private_bytes) == 32
        assert len(kp.public_bytes) == 32
        assert kp.public_bytes == pub

    # Re-running init is idempotent (does not overwrite existing keys)
    orig_pub = load_public_key("server", keys_dir=tmp_path)
    init_identities(keys_dir=tmp_path)
    assert load_public_key("server", keys_dir=tmp_path) == orig_pub


def test_cli_parser_subcommands():
    parser = build_parser()
    args = parser.parse_args(["local-up", "--transport", "ws", "--gateway-port", "1085"])
    assert args.command == "local-up"
    assert args.transport == "ws"
    assert args.gateway_port == 1085


def test_export_public_keys_strips_private_key(tmp_path: Path):
    import json
    from scripts.export_public_keys import export_public_only

    keys_dir = tmp_path / "keys"
    out_dir = tmp_path / "public_allowlist"
    exported = export_public_only(keys_dir=keys_dir, out_dir=out_dir)
    assert len(exported) == 2
    for path in exported:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "public_key_b64" in data
        assert "private_key_b64" not in data
