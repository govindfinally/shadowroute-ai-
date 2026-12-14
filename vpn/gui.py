"""1-Click Desktop VPN App (Tkinter — Zero External Dependencies, Phase 5).

Launch with:
    .venv\\Scripts\\python.exe -m vpn.cli gui
"""

from __future__ import annotations

import asyncio
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from pathlib import Path

from vpn.cli import init_identities, load_keypair, load_public_key
from vpn.control_api import VPNControlAPI
from vpn.gateway import LocalVPNGateway, UpstreamVPNConfig
from vpn.lease import LeaseManager
from vpn.rotator import DEFAULT_ROTATION_INTERVAL_SECONDS, ExitRotator, load_exit_pool_into_router
from vpn.router import IntentRouter, VPNNode
from vpn.system_proxy import OneClickUserBridge, WindowsSystemProxy
from vpn.tunnel import VPNServer

EXIT_POOL_PATH = Path("configs/exit_nodes.json")


class VPNBackgroundRuntime:
    """Runs the asyncio VPN engine (Gateway + Control API + User 1-Click Bridge) in a background thread."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

        self.lease_mgr = LeaseManager()
        self.sys_proxy = WindowsSystemProxy(dry_run=False)
        self.local_server: VPNServer | None = None
        self.gateway: LocalVPNGateway | None = None
        self.user_bridge: OneClickUserBridge | None = None
        self.control_api: VPNControlAPI | None = None
        self.router: IntentRouter | None = None
        self.rotator: ExitRotator | None = None
        self.connected: bool = False

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def submit(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    async def _connect_async(
        self,
        server_host: str,
        server_port: int,
        transport: str,
        use_local_server: bool,
        enable_windows_proxy: bool,
        auto_hop_hourly: bool = False,
    ) -> dict:
        init_identities()
        user_kp = load_keypair("user")
        server_kp = load_keypair("server")
        server_pub = load_public_key("server")

        if use_local_server:
            allowed = {load_public_key("user"), load_public_key("agent")}
            self.local_server = VPNServer(
                identity=server_kp,
                allowed_clients=allowed,
                host="127.0.0.1",
                port=server_port,
                transport=transport,
            )
            await self.local_server.start()
            server_host = "127.0.0.1"
            server_port = self.local_server.bound_port

        self.router = IntentRouter(client_identity=user_kp)
        if not use_local_server and EXIT_POOL_PATH.exists():
            load_exit_pool_into_router(EXIT_POOL_PATH, self.router)
        if not self.router.list_nodes():
            self.router.register_node(
                VPNNode(
                    node_id="primary-exit",
                    role="exit",
                    region="LOCAL" if use_local_server else "REMOTE",
                    host=server_host,
                    port=server_port,
                    public_key=server_pub,
                    transport=transport,
                )
            )

        await self.router.probe_all(timeout=3.0)
        healthy = [n for n in self.router.list_nodes() if n.role == "exit" and n.healthy]
        if not healthy:
            if self.local_server:
                await self.local_server.stop()
                self.local_server = None
            raise RuntimeError(
                f"Handshake failed with {server_host}:{server_port} (transport={transport})"
            )

        self.rotator = ExitRotator(
            router=self.router,
            client_identity=user_kp,
            enabled=auto_hop_hourly,
            interval_seconds=DEFAULT_ROTATION_INTERVAL_SECONDS,
        )
        await self.rotator.start()
        active_node = self.rotator.current_node or healthy[0]

        self.gateway = LocalVPNGateway(
            lease_manager=self.lease_mgr,
            upstream=UpstreamVPNConfig(
                client_identity=user_kp,
                expected_server_pub=active_node.public_key,
                server_host=active_node.host,
                server_port=active_node.port,
                transport=active_node.transport,
            ),
            upstream_resolver=self.rotator.resolve_upstream,
            bind_host="127.0.0.1",
            bind_port=1080,
        )
        await self.gateway.start()

        self.control_api = VPNControlAPI(
            lease_manager=self.lease_mgr,
            router=self.router,
            gateway=self.gateway,
            rotator=self.rotator,
            bind_host="127.0.0.1",
            bind_port=8081,
        )
        await self.control_api.start()

        self.user_bridge = OneClickUserBridge(
            gateway=self.gateway,
            lease_manager=self.lease_mgr,
            bind_host="127.0.0.1",
            bind_port=1081,
        )
        await self.user_bridge.start(ttl_seconds=3600.0)

        if enable_windows_proxy:
            self.sys_proxy.enable("127.0.0.1", self.user_bridge.bound_port)

        self.connected = True
        return {
            "rtt_ms": round(active_node.rtt_ms, 2),
            "gateway_port": self.gateway.bound_port,
            "bridge_port": self.user_bridge.bound_port,
            "api_port": self.control_api.bound_port,
            "api_token": self.control_api.api_token,
        }

    async def _disconnect_async(self) -> None:
        self.sys_proxy.restore()
        if self.rotator is not None:
            await self.rotator.stop()
            self.rotator = None
        if self.user_bridge is not None:
            await self.user_bridge.stop()
            self.user_bridge = None
        if self.gateway is not None:
            self.gateway.engage_kill_switch(revoke_leases=True)
            await self.gateway.stop()
            self.gateway = None
        if self.control_api is not None:
            await self.control_api.stop()
            self.control_api = None
        if self.local_server is not None:
            await self.local_server.stop()
            self.local_server = None
        self.connected = False

    def engage_kill_switch(self) -> None:
        self.sys_proxy.restore()
        if self.gateway is not None:
            self.gateway.engage_kill_switch(revoke_leases=True)

    def shutdown(self) -> None:
        if self.connected:
            fut = self.submit(self._disconnect_async())
            try:
                fut.result(timeout=3.0)
            except Exception:
                self.sys_proxy.restore()
        self._loop.call_soon_threadsafe(self._loop.stop)


class OneClickVPNGUI:
    """Clean dark-themed 1-Click Operator + Agent VPN control window."""

    def __init__(self) -> None:
        self.runtime = VPNBackgroundRuntime()
        self.root = tk.Tk()
        self.root.title("Agent-Native Hybrid VPN — 1-Click Control")
        self.root.geometry("460x530")
        self.root.configure(bg="#111827")
        self.root.resizable(False, False)

        self._api_token_value = ""
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_status()

    def _build_ui(self) -> None:
        bg = "#111827"
        card = "#1F2937"
        fg = "#F9FAFB"
        muted = "#9CA3AF"

        tk.Label(
            self.root,
            text="Agent-Native Hybrid VPN",
            font=("Segoe UI", 16, "bold"),
            bg=bg,
            fg=fg,
        ).pack(pady=(16, 4))

        self.status_lbl = tk.Label(
            self.root,
            text="● DISCONNECTED",
            font=("Segoe UI", 11, "bold"),
            bg=bg,
            fg="#F87171",
        )
        self.status_lbl.pack(pady=(0, 12))

        # Connection settings card
        frm = tk.Frame(self.root, bg=card, padx=14, pady=12)
        frm.pack(fill="x", padx=20, pady=4)

        self.local_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            frm,
            text="Use Built-in Local Exit Server (Instant Demo Mode)",
            variable=self.local_var,
            bg=card,
            fg=fg,
            selectcolor="#374151",
            activebackground=card,
            activeforeground=fg,
            command=self._toggle_host_entry,
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))

        tk.Label(frm, text="Server IP:", bg=card, fg=muted).grid(row=1, column=0, sticky="w")
        self.host_var = tk.StringVar(value="127.0.0.1")
        self.host_entry = tk.Entry(frm, textvariable=self.host_var, width=24, state="disabled")
        self.host_entry.grid(row=1, column=1, sticky="e", pady=2)

        tk.Label(frm, text="Server Port:", bg=card, fg=muted).grid(row=2, column=0, sticky="w")
        self.port_var = tk.StringVar(value="8443")
        tk.Entry(frm, textvariable=self.port_var, width=24).grid(row=2, column=1, sticky="e", pady=2)

        tk.Label(frm, text="Chameleon Transport:", bg=card, fg=muted).grid(
            row=3, column=0, sticky="w"
        )
        self.transport_var = tk.StringVar(value="ws")
        ttk.Combobox(
            frm,
            textvariable=self.transport_var,
            values=["ws", "tcp"],
            state="readonly",
            width=21,
        ).grid(row=3, column=1, sticky="e", pady=2)

        self.win_proxy_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            frm,
            text="1-Click Windows System Proxy (Auto-Route Browser)",
            variable=self.win_proxy_var,
            bg=card,
            fg=fg,
            selectcolor="#374151",
            activebackground=card,
            activeforeground=fg,
        ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))

        self.autohop_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            frm,
            text="Optional: Auto-Hop to Different Exit IP every 1 Hour",
            variable=self.autohop_var,
            bg=card,
            fg=fg,
            selectcolor="#374151",
            activebackground=card,
            activeforeground=fg,
            command=self._on_toggle_autohop,
        ).grid(row=5, column=0, columnspan=2, sticky="w", pady=(4, 0))

        # Big 1-Click Connect button
        self.connect_btn = tk.Button(
            self.root,
            text="CONNECT VPN",
            font=("Segoe UI", 12, "bold"),
            bg="#10B981",
            fg="#FFFFFF",
            activebackground="#059669",
            relief="flat",
            height=2,
            cursor="hand2",
            command=self._on_toggle_connect,
        )
        self.connect_btn.pack(fill="x", padx=20, pady=(14, 6))

        btn_row = tk.Frame(self.root, bg=bg)
        btn_row.pack(fill="x", padx=20, pady=(0, 12))

        self.hop_btn = tk.Button(
            btn_row,
            text="HOP IP NOW",
            font=("Segoe UI", 9, "bold"),
            bg="#2563EB",
            fg="#FFFFFF",
            activebackground="#1D4ED8",
            relief="flat",
            state="disabled",
            cursor="hand2",
            command=self._on_hop_now,
        )
        self.hop_btn.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.kill_btn = tk.Button(
            btn_row,
            text="EMERGENCY KILL SWITCH",
            font=("Segoe UI", 9, "bold"),
            bg="#DC2626",
            fg="#FFFFFF",
            activebackground="#B91C1C",
            relief="flat",
            cursor="hand2",
            command=self._on_kill_switch,
        )
        self.kill_btn.pack(side="right", fill="x", expand=True, padx=(6, 0))

        # Telemetry & Agent info card
        info = tk.Frame(self.root, bg=card, padx=14, pady=10)
        info.pack(fill="x", padx=20)

        self.info_lbl = tk.Label(
            info,
            text="Agent Gateway : —\nControl API   : —\nLive RTT      : —\nActive Leases : 0",
            justify="left",
            font=("Consolas", 9),
            bg=card,
            fg="#D1D5DB",
        )
        self.info_lbl.pack(anchor="w")

        self.copy_btn = tk.Button(
            info,
            text="Copy Agent API Token",
            font=("Segoe UI", 9),
            bg="#374151",
            fg=fg,
            relief="flat",
            state="disabled",
            command=self._copy_token,
        )
        self.copy_btn.pack(anchor="e", pady=(6, 0))

    def _toggle_host_entry(self) -> None:
        self.host_entry.configure(state="disabled" if self.local_var.get() else "normal")

    def _on_toggle_connect(self) -> None:
        if not self.runtime.connected:
            host = self.host_var.get().strip()
            try:
                port = int(self.port_var.get().strip())
                if not (1 <= port <= 65535):
                    raise ValueError("Port must be 1–65535")
            except ValueError as exc:
                messagebox.showerror("Invalid Port", str(exc))
                return

            self.connect_btn.configure(state="disabled", text="CONNECTING...")
            transport = self.transport_var.get()
            use_local = self.local_var.get()
            win_proxy = self.win_proxy_var.get()

            fut = self.runtime.submit(
                self.runtime._connect_async(
                    host, port, transport, use_local, win_proxy, self.autohop_var.get()
                )
            )
            self.root.after(100, lambda: self._check_connect_result(fut))
        else:
            self.connect_btn.configure(state="disabled", text="DISCONNECTING...")
            fut = self.runtime.submit(self.runtime._disconnect_async())
            self.root.after(100, lambda: self._check_disconnect_result(fut))

    def _check_connect_result(self, fut) -> None:
        if not fut.done():
            self.root.after(100, lambda: self._check_connect_result(fut))
            return
        try:
            res = fut.result()
            self._api_token_value = res["api_token"]
            self.status_lbl.configure(
                text=f"● CONNECTED ({self.transport_var.get().upper()} · {res['rtt_ms']} ms)",
                fg="#34D399",
            )
            self.connect_btn.configure(
                state="normal", text="DISCONNECT VPN", bg="#F59E0B", activebackground="#D97706"
            )
            self.copy_btn.configure(state="normal")
            self.hop_btn.configure(state="normal")
        except Exception as exc:
            self.connect_btn.configure(state="normal", text="CONNECT VPN", bg="#10B981")
            messagebox.showerror("VPN Connection Failed", str(exc))

    def _check_disconnect_result(self, fut) -> None:
        if not fut.done():
            self.root.after(100, lambda: self._check_disconnect_result(fut))
            return
        self._api_token_value = ""
        self.status_lbl.configure(text="● DISCONNECTED", fg="#F87171")
        self.connect_btn.configure(
            state="normal", text="CONNECT VPN", bg="#10B981", activebackground="#059669"
        )
        self.copy_btn.configure(state="disabled")
        self.hop_btn.configure(state="disabled")

    def _on_toggle_autohop(self) -> None:
        if self.runtime.connected and self.runtime.rotator is not None:
            self.runtime.rotator.configure(enabled=self.autohop_var.get())

    def _on_hop_now(self) -> None:
        if self.runtime.connected and self.runtime.rotator is not None:
            try:
                node = self.runtime.rotator.rotate_now(reason="gui-manual")
                self.status_lbl.configure(
                    text=f"● CONNECTED ({node.node_id} · {node.region})", fg="#34D399"
                )
            except Exception as exc:
                messagebox.showerror("Hop Failed", str(exc))

    def _on_kill_switch(self) -> None:
        self.runtime.engage_kill_switch()
        self.status_lbl.configure(text="● KILL SWITCH ENGAGED (FAIL-CLOSED)", fg="#EF4444")

    def _copy_token(self) -> None:
        if self._api_token_value:
            self.root.clipboard_clear()
            self.root.clipboard_append(self._api_token_value)
            messagebox.showinfo("Copied", "Agent Control API Bearer token copied to clipboard!")

    def _poll_status(self) -> None:
        if self.runtime.connected and self.runtime.gateway and self.runtime.control_api:
            leases = len(self.runtime.lease_mgr.list_active())
            ks = "ENGAGED" if self.runtime.gateway.kill_switch_engaged else "armed"
            exit_str = "—"
            hop_str = "OFF"
            if self.runtime.rotator and self.runtime.rotator.current_node:
                cn = self.runtime.rotator.current_node
                exit_str = f"{cn.node_id} ({cn.host}:{cn.port})"
                if self.runtime.rotator.enabled:
                    hop_str = f"ON (1h · hops={self.runtime.rotator.rotation_count})"
            self.info_lbl.configure(
                text=(
                    f"Active Exit   : {exit_str}\n"
                    f"Auto-Hop (1h) : {hop_str}\n"
                    f"Agent Gateway : 127.0.0.1:{self.runtime.gateway.bound_port} (Auth SOCKS5/HTTP)\n"
                    f"Control API   : http://127.0.0.1:{self.runtime.control_api.bound_port}\n"
                    f"Win 1-Click   : {'ON' if self.runtime.sys_proxy.is_active else 'OFF'} · KillSwitch: {ks} · Leases: {leases}"
                )
            )
        else:
            self.info_lbl.configure(
                text="Agent Gateway : —\nControl API   : —\nWin 1-Click   : OFF\nActive Leases : 0"
            )
        self.root.after(1000, self._poll_status)

    def _on_close(self) -> None:
        self.runtime.shutdown()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def launch_gui() -> None:
    OneClickVPNGUI().run()


if __name__ == "__main__":
    launch_gui()
