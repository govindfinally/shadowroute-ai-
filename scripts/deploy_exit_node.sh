#!/usr/bin/env bash
# ==============================================================================
# Agent-Native Hybrid VPN — Zero-Logging Self-Hosted Exit/Relay VPS Deployer
# Target OS: Ubuntu / Debian Linux
#
# Usage (on your remote VPS after copying `vpn/`, `requirements.txt`,
# and `configs/public_allowlist/*.key.json` to /opt/agent-vpn):
#
#   sudo bash scripts/deploy_exit_node.sh --port 8443 --transport ws
# ==============================================================================

set -euo pipefail

PORT="8443"
TRANSPORT="ws"
INSTALL_DIR="/opt/agent-vpn"
SERVICE_USER="agentvpn"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --transport) TRANSPORT="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

if [[ "$EUID" -ne 0 ]]; then
  echo "ERROR: Please run with sudo."
  exit 1
fi

echo "[1/6] Installing Python venv & UFW firewall..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv ufw >/dev/null

echo "[2/6] Creating dedicated unprivileged user (${SERVICE_USER})..."
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

echo "[3/6] Setting up Python virtual environment in ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/configs/keys"
if [[ ! -d "${INSTALL_DIR}/.venv" ]]; then
  python3 -m venv "${INSTALL_DIR}/.venv"
fi
"${INSTALL_DIR}/.venv/bin/pip" install -q --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install -q -r "${INSTALL_DIR}/requirements.txt"

echo "[4/6] Generating this node's unique Ed25519 server identity key..."
if [[ ! -f "${INSTALL_DIR}/configs/keys/server.key.json" ]]; then
  (cd "${INSTALL_DIR}" && "${INSTALL_DIR}/.venv/bin/python" -m vpn.keygen server)
fi

# Copy public-only allowlist keys if uploaded to public_allowlist/
if [[ -d "${INSTALL_DIR}/configs/public_allowlist" ]]; then
  cp -f "${INSTALL_DIR}/configs/public_allowlist/"*.key.json "${INSTALL_DIR}/configs/keys/" || true
fi

chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
chmod 700 "${INSTALL_DIR}/configs/keys"
chmod 600 "${INSTALL_DIR}/configs/keys/"*.key.json || true

echo "[5/6] Configuring UFW firewall (allow SSH + TCP/${PORT} only)..."
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow "${PORT}/tcp" >/dev/null
ufw --force enable >/dev/null

echo "[6/6] Installing hardened, zero-logging systemd service (agent-vpn.service)..."
cat >/etc/systemd/system/agent-vpn.service <<EOF
[Unit]
Description=Agent-Native Hybrid VPN Exit/Relay Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/.venv/bin/python -m vpn.cli server --host 0.0.0.0 --port ${PORT} --transport ${TRANSPORT}
Restart=always
RestartSec=3

# Zero-Logging (do not persist connection metadata to disk)
StandardOutput=null
StandardError=null

# Systemd Hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=${INSTALL_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable agent-vpn.service >/dev/null
systemctl restart agent-vpn.service

SERVER_PUB=$(python3 -c "import json; print(json.load(open('${INSTALL_DIR}/configs/keys/server.key.json'))['public_key_b64'])")
PUBLIC_IP=$(curl -s https://api.ipify.org || echo "<THIS_VPS_IP>")

echo ""
echo "=================================================================="
echo "  AGENT-VPN EXIT/RELAY NODE DEPLOYED & RUNNING (ZERO-LOGGING)"
echo "=================================================================="
echo "  Service Status : $(systemctl is-active agent-vpn.service)"
echo "  Public IP      : ${PUBLIC_IP}"
echo "  Port           : ${PORT} (transport=${TRANSPORT})"
echo "  Public Key B64 : ${SERVER_PUB}"
echo "------------------------------------------------------------------"
echo "  Add this entry to configs/exit_nodes.json on your local PC!"
echo "=================================================================="
