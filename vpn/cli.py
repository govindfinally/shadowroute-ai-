"""Operator & Network Runner CLI for the Agent-Native Hybrid VPN.

Commands:
  python -m vpn.cli init
      Generate Ed25519 identity keypairs (server, agent, user) in configs/keys/.

  python -m vpn.cli server [--host 0.0.0.0] [--port 8443] [--transport ws|tcp]
      Run the VPN Exit/Relay Server (can run locally, on a LAN device, or on a remote VPS).

  python -m vpn.cli client [--server-host 127.0.0.1] [--server-port 8443] [--transport ws|tcp]
                           [--gateway-port 1080] [--api-port 8081] [--ttl 1800]
      Connect to the VPN Server, start the Authenticated Local Gateway (SOCKS5 + HTTP CONNECT)
      and Control API, and issue an initial User Micro-Tunnel lease.

  python -m vpn.cli local-up [--port 8443] [--gateway-port 1080] [--api-port 8081] [--transport ws|tcp]
      All-in-one local runner: starts Exit Server + Local Gateway + Control API in one terminal
      so you can route real traffic (curl / browser / apps) through the encrypted VPN immediately.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import sys
from pathlib import Path

from vpn.control_api import VPNControlAPI
from vpn.crypto import KeyPair
from vpn.gateway import LocalVPNGateway, UpstreamVPNConfig
from vpn.keygen import KEYS_DIR, create_identity
from vpn.lease import LeaseManager
from vpn.router import IntentRouter, VPNNode
from vpn.tunnel import VPNServer


def load_keypair(role: str, keys_dir: Path = KEYS_DIR) -> KeyPair:
    """Load an Ed25519 KeyPair from `<keys_dir>/<role>.key.json`."""
    path = keys_dir / f"{role}.key.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Key file not found: {path}. Run `python -m vpn.cli init` first."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    return KeyPair(
        private_bytes=base64.b64decode(data["private_key_b64"]),
        public_bytes=base64.b64decode(data["public_key_b64"]),
    )


def load_public_key(role: str, keys_dir: Path = KEYS_DIR) -> bytes:
    """Load only the 32-byte Ed25519 public key for `role`."""
    path = keys_dir / f"{role}.key.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Key file not found: {path}. Run `python -m vpn.cli init` first."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    return base64.b64decode(data["public_key_b64"])


def init_identities(keys_dir: Path = KEYS_DIR) -> dict[str, Path]:
    """Ensure server, agent, and user Ed25519 keypairs exist in `keys_dir`."""
    created: dict[str, Path] = {}
    for role in ("server", "agent", "user"):
        target = keys_dir / f"{role}.key.json"
        if not target.exists():
            created[role] = create_identity(role, out_dir=keys_dir)
        else:
            created[role] = target
    return created


async def run_server(
    host: str, port: int, transport: str, keys_dir: Path = KEYS_DIR
) -> None:
    server_kp = load_keypair("server", keys_dir)
    allowed: set[bytes] = set()
    for role in ("user", "agent"):
        try:
            allowed.add(load_public_key(role, keys_dir))
        except FileNotFoundError:
            pass

    if not allowed:
        raise RuntimeError("No allowed client public keys found. Run `init` first.")

    srv = VPNServer(
        identity=server_kp,
        allowed_clients=allowed,
        host=host,
        port=port,
        transport=transport,
    )
    await srv.start()
    print(f"[VPN SERVER] Listening on {host}:{srv.bound_port} (transport={transport})")
    print(f"[VPN SERVER] Allowlisted peers: {len(allowed)} (Ed25519 strict allowlist)")
    print("[VPN SERVER] Press Ctrl+C to stop.")
    try:
        await asyncio.Event().wait()
    finally:
        await srv.stop()


async def run_client(
    server_host: str,
    server_port: int,
    transport: str,
    gateway_port: int,
    api_port: int,
    ttl_seconds: float,
    role: str = "user",
    keys_dir: Path = KEYS_DIR,
) -> None:
    client_kp = load_keypair(role, keys_dir)
    server_pub = load_public_key("server", keys_dir)

    lease_mgr = LeaseManager()
    router = IntentRouter(client_identity=client_kp)
    router.register_node(
        VPNNode(
            node_id="primary-exit",
            role="exit",
            region="LOCAL",
            host=server_host,
            port=server_port,
            public_key=server_pub,
            transport=transport,
        )
    )

    # Probe upstream server first to confirm handshake & measure RTT
    rtt = await router.probe_node("primary-exit", timeout=3.0)
    if rtt is None:
        print(
            f"[VPN CLIENT] WARNING: Could not reach {server_host}:{server_port} "
            f"(transport={transport}). Gateway will stay FAIL-CLOSED until server is up."
        )
    else:
        print(
            f"[VPN CLIENT] Authenticated handshake OK with {server_host}:{server_port} "
            f"(transport={transport}, RTT={rtt:.2f} ms)"
        )

    gw = LocalVPNGateway(
        lease_manager=lease_mgr,
        upstream=UpstreamVPNConfig(
            client_identity=client_kp,
            expected_server_pub=server_pub,
            server_host=server_host,
            server_port=server_port,
            transport=transport,
        ),
        bind_host="127.0.0.1",
        bind_port=gateway_port,
    )
    await gw.start()

    api = VPNControlAPI(
        lease_manager=lease_mgr,
        router=router,
        gateway=gw,
        bind_host="127.0.0.1",
        bind_port=api_port,
    )
    await api.start()

    lease = lease_mgr.issue_lease(
        owner=role,
        ttl_seconds=ttl_seconds,
        allowed_targets=("*:*",),
        intent="FAST",
    )

    print("\n================ VPN CONNECTED (USERSPACE GATEWAY) ================")
    print(f"  Local Proxy (HTTP CONNECT / SOCKS5): 127.0.0.1:{gw.bound_port}")
    print(f"  Lease ID (Username)                : {lease.lease_id}")
    print(f"  Auth Token (Password)              : {lease.auth_token}")
    print(f"  Lease TTL                          : {int(ttl_seconds)}s (scope: *:*)")
    print(f"  Control API                        : http://127.0.0.1:{api.bound_port}")
    print(f"  Control API Bearer Token           : {api.api_token}")
    print("-------------------------------------------------------------------")
    print("  Test with curl (HTTPS via HTTP CONNECT):")
    print(
        f'    curl.exe -x http://{lease.lease_id}:{lease.auth_token}@127.0.0.1:{gw.bound_port} https://api.ipify.org'
    )
    print("  Test with curl (SOCKS5):")
    print(
        f'    curl.exe --socks5-hostname {lease.lease_id}:{lease.auth_token}@127.0.0.1:{gw.bound_port} https://api.ipify.org'
    )
    print("===================================================================\n")
    print("[VPN CLIENT] Press Ctrl+C to disconnect and revoke leases.")

    try:
        await asyncio.Event().wait()
    finally:
        gw.engage_kill_switch(revoke_leases=True)
        await api.stop()
        await gw.stop()


async def run_local_up(
    server_port: int,
    gateway_port: int,
    api_port: int,
    transport: str,
    ttl_seconds: float,
    keys_dir: Path = KEYS_DIR,
) -> None:
    init_identities(keys_dir)
    server_kp = load_keypair("server", keys_dir)
    allowed = {load_public_key("user", keys_dir), load_public_key("agent", keys_dir)}

    srv = VPNServer(
        identity=server_kp,
        allowed_clients=allowed,
        host="127.0.0.1",
        port=server_port,
        transport=transport,
    )
    await srv.start()
    print(f"[LOCAL-UP] Exit Server started on 127.0.0.1:{srv.bound_port} (transport={transport})")
    try:
        await run_client(
            server_host="127.0.0.1",
            server_port=srv.bound_port,
            transport=transport,
            gateway_port=gateway_port,
            api_port=api_port,
            ttl_seconds=ttl_seconds,
            role="user",
            keys_dir=keys_dir,
        )
    finally:
        await srv.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m vpn.cli",
        description="Agent-Native Hybrid VPN Operator & Network CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Generate Ed25519 identity keys (server, agent, user)")

    p_srv = sub.add_parser("server", help="Start the VPN Exit/Relay Server")
    p_srv.add_argument("--host", default="0.0.0.0")
    p_srv.add_argument("--port", type=int, default=8443)
    p_srv.add_argument("--transport", choices=["tcp", "ws"], default="ws")

    p_cli = sub.add_parser("client", help="Connect to VPN Server & start Local Gateway + API")
    p_cli.add_argument("--server-host", default="127.0.0.1")
    p_cli.add_argument("--server-port", type=int, default=8443)
    p_cli.add_argument("--transport", choices=["tcp", "ws"], default="ws")
    p_cli.add_argument("--gateway-port", type=int, default=1080)
    p_cli.add_argument("--api-port", type=int, default=8081)
    p_cli.add_argument("--ttl", type=float, default=1800.0)
    p_cli.add_argument("--role", choices=["user", "agent"], default="user")

    p_up = sub.add_parser(
        "local-up", help="Start local Exit Server + Gateway + Control API together"
    )
    p_up.add_argument("--port", type=int, default=8443)
    p_up.add_argument("--gateway-port", type=int, default=1080)
    p_up.add_argument("--api-port", type=int, default=8081)
    p_up.add_argument("--transport", choices=["tcp", "ws"], default="ws")
    p_up.add_argument("--ttl", type=float, default=1800.0)

    sub.add_parser("gui", help="Launch the 1-Click Desktop VPN GUI")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            paths = init_identities()
            for role, path in paths.items():
                pub_b64 = base64.b64encode(load_public_key(role)).decode("ascii")
                print(f"  [{role}] {path}  (pub: {pub_b64})")
            return 0
        if args.command == "server":
            asyncio.run(run_server(args.host, args.port, args.transport))
            return 0
        if args.command == "client":
            asyncio.run(
                run_client(
                    args.server_host,
                    args.server_port,
                    args.transport,
                    args.gateway_port,
                    args.api_port,
                    args.ttl,
                    role=args.role,
                )
            )
            return 0
        if args.command == "local-up":
            asyncio.run(
                run_local_up(
                    args.port,
                    args.gateway_port,
                    args.api_port,
                    args.transport,
                    args.ttl,
                )
            )
            return 0
        if args.command == "gui":
            from vpn.gui import launch_gui

            launch_gui()
            return 0
    except KeyboardInterrupt:
        print("\n[VPN] Shutdown complete.")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
