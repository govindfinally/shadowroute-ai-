# VPN Security & Threat Model

 **Status:** Complete (Phases 1–4 Implemented & Verified)

---

## Implemented Security Controls
1. **Strict Peer Allowlist (Zero-Trust):** Server drops any client whose Ed25519 public key is not explicitly allowlisted before completing the handshake.
2. **Anti-MITM Server Pinning:** Client verifies the server's pinned Ed25519 identity public key and replay-bound transcript signature.
3. **Perfect Forward Secrecy (PFS):** Fresh X25519 ephemeral keys are generated on every connection, every Chameleon transport morph, and every hop in an Onion Multi-Hop chain.
4. **AEAD Confidentiality & Integrity:** Every post-handshake frame is encrypted with `ChaCha20-Poly1305` using a fresh 12-byte random nonce (`os.urandom(12)`) and AAD-bound message type.
5. **Ephemeral Micro-Tunnel Leases (`vpn/lease.py`):** Constant-time token verification (`hmac.compare_digest`), strict TTL auto-expiry, wildcard host:port allowlisting, and token wiping on revocation.
6. **Local Process Isolation & Fail-Closed Kill Switch (`vpn/gateway.py`):** Loopback-only binding (`127.0.0.1`), zero anonymous connections, and hard-fail (`503`/`502` or SOCKS5 error) with zero fallback to host direct internet.
7. **Onion Multi-Hop Separation (`vpn/router.py`):** Relay node sees only encrypted inner tunnel bytes going to Exit node (never target host/plaintext); Exit node sees only Relay IP (never Client IP).
8. **Authenticated Control Plane (`vpn/control_api.py`):** Loopback-only HTTP/JSON API gated by a 256-bit Bearer token (`hmac.compare_digest`); `GET /leases` never exposes lease `auth_token`s.
