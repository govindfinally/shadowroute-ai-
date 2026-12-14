"""Safe Windows 1-Click System Proxy Manager + Local User Bridge (Phase 5).

Why two ports?
  - Agent Gateway (`LocalVPNGateway`, e.g. 127.0.0.1:1080): strictly requires
    per-lease `lease_id:auth_token` credentials so only authorized Agents/tools can use it.
  - User 1-Click Bridge (`OneClickUserBridge`, e.g. 127.0.0.1:1081): runs ONLY while
    the user clicks Connect. Internally injects the user's Ephemeral Lease credentials
    into the encrypted VPN tunnel and toggles Windows HKCU System Proxy (zero Admin rights!),
    automatically restoring the exact prior Windows proxy settings on disconnect/exit.
"""

from __future__ import annotations

import asyncio
import atexit
import base64
import ctypes
import sys
from dataclasses import dataclass

from vpn.gateway import LocalVPNGateway
from vpn.lease import LeaseManager, MicroTunnelLease

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37


@dataclass(frozen=True)
class ProxySnapshot:
    """Saved Windows HKCU proxy state so we can restore it cleanly on disconnect."""

    proxy_enable: int
    proxy_server: str | None


class WindowsSystemProxy:
    """Safely enables/restores per-user Windows System Proxy (no Admin needed)."""

    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self._snapshot: ProxySnapshot | None = None
        self._active: bool = False
        self._dry_state: dict[str, object] = {"ProxyEnable": 0, "ProxyServer": None}

    @property
    def is_active(self) -> bool:
        return self._active

    def _notify_wininet(self) -> None:
        if self.dry_run or sys.platform != "win32":
            return
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
            wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
        except Exception:
            pass

    def enable(self, host: str = "127.0.0.1", port: int = 1081) -> None:
        """Snapshot current Windows proxy settings and enable `host:port`."""
        proxy_value = f"{host}:{port}"
        if self.dry_run or sys.platform != "win32":
            if self._snapshot is None:
                self._snapshot = ProxySnapshot(
                    proxy_enable=int(self._dry_state["ProxyEnable"]),
                    proxy_server=(
                        str(self._dry_state["ProxyServer"])
                        if self._dry_state["ProxyServer"] is not None
                        else None
                    ),
                )
            self._dry_state["ProxyEnable"] = 1
            self._dry_state["ProxyServer"] = proxy_value
            self._active = True
            return

        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_ALL_ACCESS
        ) as key:
            if self._snapshot is None:
                try:
                    prev_enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except FileNotFoundError:
                    prev_enable = 0
                try:
                    prev_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except FileNotFoundError:
                    prev_server = None
                self._snapshot = ProxySnapshot(
                    proxy_enable=int(prev_enable),
                    proxy_server=str(prev_server) if prev_server is not None else None,
                )

            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_value)

        self._active = True
        self._notify_wininet()
        atexit.register(self.restore)

    def restore(self) -> None:
        """Restore the exact Windows proxy state captured before `enable()`."""
        if not self._active or self._snapshot is None:
            return

        snap = self._snapshot
        if self.dry_run or sys.platform != "win32":
            self._dry_state["ProxyEnable"] = snap.proxy_enable
            self._dry_state["ProxyServer"] = snap.proxy_server
            self._active = False
            self._snapshot = None
            return

        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_ALL_ACCESS
            ) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, snap.proxy_enable)
                if snap.proxy_server is not None:
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, snap.proxy_server)
                else:
                    try:
                        winreg.DeleteValue(key, "ProxyServer")
                    except FileNotFoundError:
                        pass
        finally:
            self._active = False
            self._snapshot = None
            self._notify_wininet()


class OneClickUserBridge:
    """Loopback HTTP CONNECT bridge that injects the User's active lease into `LocalVPNGateway`.

    Browsers (Chrome/Edge) cannot read proxy credentials from the Windows registry.
    This lightweight bridge runs ONLY while 1-Click VPN is connected, attaches the user's
    `lease_id:auth_token` header automatically, and forwards into the authenticated VPN gateway.
    """

    def __init__(
        self,
        gateway: LocalVPNGateway,
        lease_manager: LeaseManager,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
    ) -> None:
        if bind_host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("OneClickUserBridge must bind to loopback only")
        self.gateway = gateway
        self.lease_manager = lease_manager
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.user_lease: MicroTunnelLease | None = None
        self._server: asyncio.Server | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("OneClickUserBridge is not started")
        return self._server.sockets[0].getsockname()[1]

    async def start(self, ttl_seconds: float = 3600.0) -> MicroTunnelLease:
        self.user_lease = self.lease_manager.issue_lease(
            owner="user-oneclick",
            ttl_seconds=ttl_seconds,
            allowed_targets=("*:*",),
            intent="FAST",
        )
        self._server = await asyncio.start_server(
            self._handle_browser_conn, self.bind_host, self.bind_port
        )
        return self.user_lease

    async def stop(self) -> None:
        if self.user_lease is not None:
            self.lease_manager.revoke_lease(self.user_lease.lease_id)
            self.user_lease = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_browser_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        gw_writer: asyncio.StreamWriter | None = None
        try:
            if self.user_lease is None or not self.user_lease.is_active():
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                await writer.drain()
                return

            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("ascii", errors="replace").split("\r\n")
            if not lines:
                return

            creds = base64.b64encode(
                f"{self.user_lease.lease_id}:{self.user_lease.auth_token}".encode("utf-8")
            ).decode("ascii")

            # Inject Proxy-Authorization header before forwarding to authenticated LocalVPNGateway
            injected = [lines[0], f"Proxy-Authorization: Basic {creds}"]
            for line in lines[1:]:
                if line and not line.lower().startswith("proxy-authorization:"):
                    injected.append(line)
            forwarded_head = ("\r\n".join(injected) + "\r\n\r\n").encode("ascii")

            gw_reader, gw_writer = await asyncio.open_connection(
                "127.0.0.1", self.gateway.bound_port
            )
            gw_writer.write(forwarded_head)
            await gw_writer.drain()

            async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await src.read(4096)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                except Exception:
                    pass

            await asyncio.gather(_pipe(reader, gw_writer), _pipe(gw_reader, writer))
        except Exception:
            pass
        finally:
            writer.close()
            if gw_writer is not None:
                gw_writer.close()
