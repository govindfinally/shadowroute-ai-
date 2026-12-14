# VPN Network Connection & Operator Usage Guide

> **Module:** `vpn/cli.py`  
> **Default Transport:** Chameleon WebSocket (`ws`) — switchable to raw TCP (`tcp`)

---

## 1. Quick Start: Connect on This PC (All-in-One Live Test)
Starts a local Exit Server + Authenticated Local Gateway (`127.0.0.1:1080`) + Control API (`127.0.0.1:8081`) and prints your live Lease credentials:

```powershell
.venv\Scripts\python.exe -m vpn.cli local-up --transport ws --gateway-port 1080 --api-port 8081
```

Then in a **second terminal**, test real internet HTTPS traffic through the encrypted VPN tunnel using the printed `lease_id` and `auth_token`:

```powershell
# Via HTTP CONNECT:
curl.exe -x http://<lease_id>:<auth_token>@127.0.0.1:1080 https://api.ipify.org

# Via SOCKS5:
curl.exe --socks5-hostname <lease_id>:<auth_token>@127.0.0.1:1080 https://api.ipify.org
```

*(Note: When running both Server and Client on the same PC, traffic is fully encrypted end-to-end through the VPN tunnel, though your public IP stays the same because it exits from the same machine.)*

---

## 2. Connect Across Your LAN or Remote Cloud VPS (Real Exit IP)
1. **Generate keys once:**
   ```powershell
   .venv\Scripts\python.exe -m vpn.cli init
   ```
   Keys are stored in `configs/keys/` (`server.key.json`, `user.key.json`, `agent.key.json` — gitignored).

2. **On your Exit Machine (another PC on WiFi/LAN, Linux VM, or Cloud VPS):**
   - Copy `vpn/`, `requirements.txt`, `configs/keys/server.key.json`, and the `public_key_b64` of `user` & `agent` (never copy private keys to machines that don't need them).
   - Start the Exit Server (open port `8443/tcp` on that machine's firewall):
     ```powershell
     .venv\Scripts\python.exe -m vpn.cli server --host 0.0.0.0 --port 8443 --transport ws
     ```

3. **On Your Local PC (Client + Gateway):**
   ```powershell
   .venv\Scripts\python.exe -m vpn.cli client --server-host <EXIT_SERVER_IP> --server-port 8443 --transport ws --gateway-port 1080
   ```

4. **Route Browser / Apps / Agent:**
   - Point any HTTP/SOCKS5-capable app, browser profile, or Python Agent to `127.0.0.1:1080` with `username = <lease_id>` and `password = <auth_token>`.
   - Unauthenticated apps on your PC are strictly rejected (`407` / SOCKS5 auth fail).

---

## 3. Control & Telemetry API Quick Commands
```powershell
# Check live VPN status:
curl.exe -H "Authorization: Bearer <API_TOKEN>" http://127.0.0.1:8081/status

# Probe nodes for live RTT:
curl.exe -X POST -H "Authorization: Bearer <API_TOKEN>" http://127.0.0.1:8081/probe

# Engage Fail-Closed Kill Switch & revoke all leases:
curl.exe -X POST -H "Authorization: Bearer <API_TOKEN>" -H "Content-Type: application/json" -d "{\"engaged\":true,\"revoke_leases\":true}" http://127.0.0.1:8081/kill-switch
```

---

## 4. 1-Click Desktop App (Zero Manual Proxy Setup!)
Launch the 1-Click Desktop GUI:
```powershell
.venv\Scripts\python.exe -m vpn.cli gui
```
- Click **CONNECT VPN** -> automatically starts the Authenticated Agent Gateway (`127.0.0.1:1080`), Control API (`127.0.0.1:8081`), User 1-Click Bridge (`127.0.0.1:1081`), and enables Windows System Proxy so Chrome/Edge route through the encrypted VPN with zero manual configuration.
- Click **DISCONNECT VPN** (or close the window) -> automatically restores your original Windows proxy settings and revokes the user lease.
- Click **Copy Agent API Token** -> paste into your Python Agent's `AgentVPNClient(api_token=...)`.

## 5. Python Agent SDK Usage (`vpn/agent_sdk.py`)
```python
from vpn.agent_sdk import AgentVPNClient

vpn = AgentVPNClient(api_token="<API_TOKEN>", api_port=8081)
async with vpn.micro_tunnel(
    owner="network-routing-agent",
    ttl_seconds=120,
    allowed_targets=["*.github.com:443"],
    intent="FAST",
) as tunnel:
    # Use tunnel.http_proxy_url or tunnel.socks5_url in httpx / aiohttp / curl
    ...
# Lease is automatically revoked on exit!
```

---

## 6. Optional 1-Hour Auto-Hop & Real Multi-IP Exit Pool (`configs/exit_nodes.json`)
To jump across **real different public IP addresses** every 1 hour (or on demand):
1. Copy `configs/exit_nodes.example.json` -> `configs/exit_nodes.json`.
2. Deploy `python -m vpn.cli server --host 0.0.0.0 --port 8443 --transport ws` on 2+ real exit machines (e.g., **Oracle Cloud Always Free VMs**, **GCP `e2-micro` Always Free**, **AWS Free Tier**, cheap VPSs in different countries, or another device on mobile hotspot/separate ISP).
3. Put each server's IP and `public_key_b64` into `configs/exit_nodes.json`.
4. In the 1-Click GUI (`python -m vpn.cli gui`), uncheck *"Use Built-in Local Exit Server"*, check **"Optional: Auto-Hop to Different Exit IP every 1 Hour"**, and click **CONNECT VPN** (or click **HOP IP NOW** anytime!).
