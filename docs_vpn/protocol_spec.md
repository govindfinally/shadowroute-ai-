# VPN Wire Protocol & Control API Specification (v1)

> **Status:** Complete (Phases 1–4 Implemented & Verified)

---

## 1. Binary Frame Format (`vpn/protocol.py`)
```text
+----------+---------+----------+----------------+-------------------+
| Magic 2B | Ver  1B | Type  1B | PayloadLen  4B | Payload (N bytes) |
+----------+---------+----------+----------------+-------------------+
```
- Big-endian `!2sBBI`, 8-byte header, Magic `b"NV"`, Version `1`, `MAX_PAYLOAD_SIZE = 1 MiB`.

## 2. Message Types
| Code | Name | Purpose |
| :--- | :--- | :--- |
| `1` | `HANDSHAKE_INIT` | Client ephemeral X25519 pubkey + Ed25519 identity signature |
| `2` | `HANDSHAKE_RESP` | Server allowlist verification + ephemeral pubkey + replay-bound signature |
| `3` | `LEASE_REQUEST` | Client requests scoped Micro-Tunnel lease |
| `4` | `LEASE_GRANT` | Server returns acknowledged `lease_id` and session parameters |
| `5` | `DATA` | Encrypted application payload (or inner onion frames in `MULTI_HOP`) |
| `6` | `HEARTBEAT` | Encrypted keepalive + RTT latency probe |
| `7` | `CONTROL` | Encrypted control commands (`connect`, transport morph, lease revoke) |
| `255` | `ERROR` | Protocol/auth error |

## 3. Encrypted Payload Format (`vpn/crypto.py`)
```text
+--------------------+---------------------------------------------+
| Nonce (12 bytes)   | Ciphertext (M bytes) + Poly1305 Tag (16 B)  |
+--------------------+---------------------------------------------+
```
- `session_key = HKDF-SHA256(X25519(my_eph_priv, peer_eph_pub), salt=client_nonce+server_nonce, info=b"agent-vpn-v1-session-key", length=32)`
- AAD binds `NV1|<msg_type>`.

## 4. Mutual Authenticated Handshake (`vpn/handshake.py`)
1. `HANDSHAKE_INIT`: Client signs `b"NV1-INIT|" + client_id_pub + client_eph_pub + client_nonce`.
2. Server verifies `client_id_pub in allowed_client_pubkeys` and Ed25519 signature.
3. `HANDSHAKE_RESP`: Server signs `b"NV1-RESP|" + server_id_pub + server_eph_pub + server_nonce + client_nonce`.
4. Client pins `server_id_pub == expected_server_pub` (anti-MITM) and derives `session_key`.

## 5. Chameleon Pluggable Transports (`vpn/transport.py`)
- **`tcp` (`RawTCPChannel`):** Direct length-prefixed binary frames over TCP.
- **`ws` (`WebSocketChannel`):** Zero-dependency RFC 6455 HTTP/1.1 Upgrade (`GET /vpn-ws`) + masked binary frames.

## 6. Onion Multi-Hop Tunneling (`vpn/router.py`)
- `TunnelCarrierChannel` adapts the outer encrypted `SecureSession` (`Client <-> Relay`) into a `TransportChannel`.
- Client runs a second full `client_handshake()` inside `TunnelCarrierChannel` directly with the Exit node (`Client <-> Exit`), achieving double ChaCha20-Poly1305 encryption and double X25519 PFS.

## 7. Local Scoped Gateway (`vpn/gateway.py`)
- Loopback-only (`127.0.0.1`), auto-detects **SOCKS5 (`0x05`, RFC 1928 + 1929)** and **HTTP CONNECT (`Proxy-Authorization: Basic base64(lease_id:auth_token)`)**.

## 8. Local Control & Telemetry API (`vpn/control_api.py`)
Loopback-only (`127.0.0.1`), requires `Authorization: Bearer <api_token>` (constant-time verified):
- `GET /status` — VPN health, kill switch state, gateway port, active lease & node counts.
- `GET /nodes` — Registered nodes & live RTT/health telemetry.
- `POST /probe` — Concurrently probes all nodes and returns updated telemetry.
- `GET /leases` — Lists active leases (metadata + byte stats; never exposes `auth_token`).
- `POST /leases` — Issues a new Ephemeral Micro-Tunnel lease (`owner`, `ttl_seconds`, `allowed_targets`, `intent`).
- `DELETE /leases/<lease_id>` — Revokes a lease immediately.
- `POST /kill-switch` — Engages/disengages Fail-Closed Kill Switch (`{"engaged": bool, "revoke_leases": bool}`).
- `GET /rotation` — Current active exit node, optional auto-hop enabled status, interval, countdown, and recent hop history.
- `POST /rotation` — Live toggle (`{"enabled": true/false, "interval_seconds": 3600}`).
- `POST /rotate-now` — Immediately jump to a different healthy Exit Node.
