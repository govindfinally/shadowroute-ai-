# Self-Hosted Zero-Logging VPS Deployment Guide

Deploy your own Relay & Exit VPN nodes on any Ubuntu/Debian VPS (Oracle Cloud Always Free, GCP `e2-micro`, Hetzner, AWS, etc.) with **0 external monitoring** and **100% ownership**.

---

## Step 1: Export Public-Only Keys on Your Laptop
Run on your Windows PC (`D:\Network_Routing_Agent`):
```powershell
.venv\Scripts\python.exe scripts/export_public_keys.py
```
This creates `configs/public_allowlist/user.key.json` and `agent.key.json` containing **ONLY public keys** (your private keys never leave your laptop!).

---

## Step 2: Upload Files to Your Ubuntu/Debian VPS
Replace `<USER>@<VPS_IP>` with your VPS SSH login:
```powershell
ssh <USER>@<VPS_IP> "sudo mkdir -p /opt/agent-vpn/configs/public_allowlist && sudo chown -R $USER:$USER /opt/agent-vpn"
scp -r vpn requirements.txt scripts <USER>@<VPS_IP>:/opt/agent-vpn/
scp configs/public_allowlist/*.key.json <USER>@<VPS_IP>:/opt/agent-vpn/configs/public_allowlist/
```

---

## Step 3: Run the 1-Command Zero-Logging Deploy Script on the VPS
SSH into your VPS and run:
```bash
cd /opt/agent-vpn
sudo bash scripts/deploy_exit_node.sh --port 8443 --transport ws
```
*(Also make sure port **TCP 8443** is allowed in your Cloud Provider's Security Group / Firewall dashboard!)*

What the script automatically configures:
- Dedicated unprivileged user `agentvpn` (never runs as root)
- Unique Ed25519 `server.key.json` (`chmod 600`)
- `ufw` firewall blocking everything except SSH (`22/tcp`) and VPN (`8443/tcp`)
- Hardened `systemd` service (`agent-vpn.service`) with `StandardOutput=null` (zero disk logging!) and auto-restart on reboot
- Prints this VPS's **`Public IP`** and **`Public Key B64`**

---

## Step 4: Add Your Node(s) to `configs/exit_nodes.json` on Your Laptop
1. Copy `configs/exit_nodes.example.json` -> `configs/exit_nodes.json`.
2. Paste the printed `Public IP` and `Public Key B64` for each VPS you deployed (1 VPS = Single Exit, 2+ VPSs = **1-Hour Auto-Hop** + **2-Provider Onion `MULTI_HOP`**!).
3. Launch your 1-Click GUI:
   ```powershell
   .venv\Scripts\python.exe -m vpn.cli gui
   ```
   Uncheck *"Use Built-in Local Exit Server"*, optionally check **"Auto-Hop to Different Exit IP every 1 Hour"**, and click **CONNECT VPN**!
