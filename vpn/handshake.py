"""Mutual Authenticated Handshake & Encrypted Session Wrapper (Phase 2).

Handshake Flow (see docs_vpn/protocol_spec.md):
  1. Client -> Server (HANDSHAKE_INIT):
       {client_id_pub, client_eph_pub, client_nonce, sig_over_init}
  2. Server checks:
       - client_id_pub is in `allowed_client_pubkeys` (strict allowlist!)
       - Ed25519 signature over init transcript is valid
  3. Server -> Client (HANDSHAKE_RESP):
       {server_id_pub, server_eph_pub, server_nonce, sig_over_resp_binding_client_nonce}
  4. Client checks:
       - server_id_pub == expected_server_pub (prevents MITM / rogue server)
       - Ed25519 signature over response transcript is valid
  5. Both sides compute:
       salt = client_nonce + server_nonce
       session_key = derive_session_key(my_eph_priv, peer_eph_pub, salt=salt)
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from vpn.crypto import (
    KeyPair,
    decrypt_packet,
    derive_session_key,
    encrypt_packet,
    generate_ephemeral_keypair,
    sign_data,
    verify_signature,
)
from vpn.protocol import Frame, MessageType
from vpn.transport import TransportChannel

HANDSHAKE_NONCE_SIZE = 16


class HandshakeError(Exception):
    """Raised when peer authentication or key exchange fails."""


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _init_transcript(
    client_id_pub: bytes, client_eph_pub: bytes, client_nonce: bytes
) -> bytes:
    return b"NV1-INIT|" + client_id_pub + client_eph_pub + client_nonce


def _resp_transcript(
    server_id_pub: bytes,
    server_eph_pub: bytes,
    server_nonce: bytes,
    client_nonce: bytes,
) -> bytes:
    return b"NV1-RESP|" + server_id_pub + server_eph_pub + server_nonce + client_nonce


@dataclass
class SecureSession:
    """Authenticated, ChaCha20-Poly1305 encrypted VPN session over any Chameleon carrier."""

    channel: TransportChannel
    session_key: bytes
    peer_id_pub: bytes

    async def send_encrypted(self, msg_type: MessageType, plaintext: bytes) -> None:
        """Encrypt plaintext with ChaCha20-Poly1305 (binding msg_type as AAD) and send."""
        aad = f"NV1|{int(msg_type)}".encode("ascii")
        ciphertext = encrypt_packet(self.session_key, plaintext, associated_data=aad)
        await self.channel.send_frame(Frame(msg_type=msg_type, payload=ciphertext))

    async def recv_encrypted(self) -> tuple[MessageType, bytes]:
        """Receive a frame, verify Poly1305 auth tag + AAD, and return (msg_type, plaintext)."""
        frame = await self.channel.recv_frame()
        if frame.msg_type == MessageType.ERROR:
            raise HandshakeError(f"Peer error: {frame.payload.decode('utf-8', errors='replace')}")
        aad = f"NV1|{int(frame.msg_type)}".encode("ascii")
        plaintext = decrypt_packet(self.session_key, frame.payload, associated_data=aad)
        return frame.msg_type, plaintext

    async def close(self) -> None:
        await self.channel.close()


async def client_handshake(
    channel: TransportChannel,
    client_identity: KeyPair,
    expected_server_pub: bytes,
) -> SecureSession:
    """Perform the client side of the mutual Ed25519 + X25519 handshake."""
    client_eph = generate_ephemeral_keypair()
    client_nonce = os.urandom(HANDSHAKE_NONCE_SIZE)

    transcript = _init_transcript(
        client_identity.public_bytes, client_eph.public_bytes, client_nonce
    )
    signature = sign_data(client_identity.private_bytes, transcript)

    init_payload = json.dumps(
        {
            "client_id_pub": _b64e(client_identity.public_bytes),
            "client_eph_pub": _b64e(client_eph.public_bytes),
            "client_nonce": _b64e(client_nonce),
            "signature": _b64e(signature),
        }
    ).encode("utf-8")

    await channel.send_frame(Frame(msg_type=MessageType.HANDSHAKE_INIT, payload=init_payload))

    resp_frame = await channel.recv_frame()
    if resp_frame.msg_type == MessageType.ERROR:
        raise HandshakeError(
            f"Server rejected handshake: {resp_frame.payload.decode('utf-8', errors='replace')}"
        )
    if resp_frame.msg_type != MessageType.HANDSHAKE_RESP:
        raise HandshakeError(f"Expected HANDSHAKE_RESP, got {resp_frame.msg_type}")

    resp = json.loads(resp_frame.payload.decode("utf-8"))
    server_id_pub = _b64d(resp["server_id_pub"])
    server_eph_pub = _b64d(resp["server_eph_pub"])
    server_nonce = _b64d(resp["server_nonce"])
    server_sig = _b64d(resp["signature"])

    if server_id_pub != expected_server_pub:
        raise HandshakeError("Server identity public key mismatch (possible MITM!)")

    expected_transcript = _resp_transcript(
        server_id_pub, server_eph_pub, server_nonce, client_nonce
    )
    if not verify_signature(server_id_pub, server_sig, expected_transcript):
        raise HandshakeError("Invalid server Ed25519 handshake signature")

    session_key = derive_session_key(
        client_eph.private_bytes, server_eph_pub, salt=client_nonce + server_nonce
    )
    return SecureSession(
        channel=channel,
        session_key=session_key,
        peer_id_pub=server_id_pub,
    )


async def server_handshake(
    channel: TransportChannel,
    server_identity: KeyPair,
    allowed_client_pubkeys: set[bytes],
) -> SecureSession:
    """Perform the server side of the mutual Ed25519 + X25519 handshake."""
    init_frame = await channel.recv_frame()
    if init_frame.msg_type != MessageType.HANDSHAKE_INIT:
        await channel.send_frame(
            Frame(msg_type=MessageType.ERROR, payload=b"expected HANDSHAKE_INIT")
        )
        raise HandshakeError(f"Expected HANDSHAKE_INIT, got {init_frame.msg_type}")

    try:
        init = json.loads(init_frame.payload.decode("utf-8"))
        client_id_pub = _b64d(init["client_id_pub"])
        client_eph_pub = _b64d(init["client_eph_pub"])
        client_nonce = _b64d(init["client_nonce"])
        client_sig = _b64d(init["signature"])
    except Exception as exc:
        await channel.send_frame(Frame(msg_type=MessageType.ERROR, payload=b"malformed init"))
        raise HandshakeError("Malformed HANDSHAKE_INIT payload") from exc

    # Strict Zero-Trust Allowlist Check
    if client_id_pub not in allowed_client_pubkeys:
        await channel.send_frame(
            Frame(msg_type=MessageType.ERROR, payload=b"unauthorized peer")
        )
        raise HandshakeError("Client public key is not in allowlist")

    expected_transcript = _init_transcript(client_id_pub, client_eph_pub, client_nonce)
    if not verify_signature(client_id_pub, client_sig, expected_transcript):
        await channel.send_frame(
            Frame(msg_type=MessageType.ERROR, payload=b"invalid signature")
        )
        raise HandshakeError("Invalid client Ed25519 handshake signature")

    server_eph = generate_ephemeral_keypair()
    server_nonce = os.urandom(HANDSHAKE_NONCE_SIZE)
    resp_transcript = _resp_transcript(
        server_identity.public_bytes,
        server_eph.public_bytes,
        server_nonce,
        client_nonce,
    )
    server_sig = sign_data(server_identity.private_bytes, resp_transcript)

    resp_payload = json.dumps(
        {
            "server_id_pub": _b64e(server_identity.public_bytes),
            "server_eph_pub": _b64e(server_eph.public_bytes),
            "server_nonce": _b64e(server_nonce),
            "signature": _b64e(server_sig),
        }
    ).encode("utf-8")

    await channel.send_frame(Frame(msg_type=MessageType.HANDSHAKE_RESP, payload=resp_payload))

    session_key = derive_session_key(
        server_eph.private_bytes, client_eph_pub, salt=client_nonce + server_nonce
    )
    return SecureSession(
        channel=channel,
        session_key=session_key,
        peer_id_pub=client_id_pub,
    )
