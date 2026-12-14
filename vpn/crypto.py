"""Core Cryptography Module for the Agent-Native Hybrid VPN.

Implements the primitives defined in `docs_vpn/protocol_spec.md` and `docs_vpn/security_model.md`:
  - Ed25519: Long-term identity keypairs + handshake signatures (allowlist auth)
  - X25519:  Per-session ephemeral keypairs + ECDH key exchange (Perfect Forward Secrecy)
  - HKDF-SHA256: Derives uniform 32-byte symmetric session keys from ECDH shared secrets
  - ChaCha20-Poly1305: Authenticated Encryption (AEAD) with fresh 12-byte random nonces
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

NONCE_SIZE = 12  # ChaCha20-Poly1305 96-bit nonce
TAG_SIZE = 16  # Poly1305 128-bit authentication tag
SESSION_KEY_SIZE = 32  # 256-bit symmetric key
HKDF_INFO = b"agent-vpn-v1-session-key"


@dataclass(frozen=True)
class KeyPair:
    """Raw 32-byte private and public key pair."""

    private_bytes: bytes
    public_bytes: bytes


def generate_identity_keypair() -> KeyPair:
    """Generate a new Ed25519 identity keypair (raw 32-byte private & public keys)."""
    priv = Ed25519PrivateKey.generate()
    return KeyPair(
        private_bytes=priv.private_bytes(
            encoding=Encoding.Raw,
            format=PrivateFormat.Raw,
            encryption_algorithm=NoEncryption(),
        ),
        public_bytes=priv.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        ),
    )


def sign_data(identity_private_bytes: bytes, message: bytes) -> bytes:
    """Sign `message` with an Ed25519 private key (returns 64-byte signature)."""
    priv = Ed25519PrivateKey.from_private_bytes(identity_private_bytes)
    return priv.sign(message)


def verify_signature(
    identity_public_bytes: bytes, signature: bytes, message: bytes
) -> bool:
    """Verify an Ed25519 signature. Returns True if valid, False otherwise."""
    pub = Ed25519PublicKey.from_public_bytes(identity_public_bytes)
    try:
        pub.verify(signature, message)
        return True
    except InvalidSignature:
        return False


def generate_ephemeral_keypair() -> KeyPair:
    """Generate a fresh X25519 ephemeral keypair (raw 32-byte private & public keys)."""
    priv = X25519PrivateKey.generate()
    return KeyPair(
        private_bytes=priv.private_bytes(
            encoding=Encoding.Raw,
            format=PrivateFormat.Raw,
            encryption_algorithm=NoEncryption(),
        ),
        public_bytes=priv.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        ),
    )


def derive_session_key(
    my_private_bytes: bytes,
    peer_public_bytes: bytes,
    salt: bytes | None = None,
) -> bytes:
    """Perform X25519 ECDH + HKDF-SHA256 to derive a 32-byte symmetric session key."""
    priv = X25519PrivateKey.from_private_bytes(my_private_bytes)
    pub = X25519PublicKey.from_public_bytes(peer_public_bytes)
    shared_secret = priv.exchange(pub)

    hkdf = HKDF(
        algorithm=SHA256(),
        length=SESSION_KEY_SIZE,
        salt=salt,
        info=HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def encrypt_packet(
    session_key: bytes,
    plaintext: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """Encrypt plaintext using ChaCha20-Poly1305 with a fresh 12-byte random nonce.

    Returns:
        nonce (12 bytes) + ciphertext_with_tag
    """
    if len(session_key) != SESSION_KEY_SIZE:
        raise ValueError(
            f"session_key must be {SESSION_KEY_SIZE} bytes, got {len(session_key)}"
        )
    nonce = os.urandom(NONCE_SIZE)
    aead = ChaCha20Poly1305(session_key)
    ciphertext = aead.encrypt(nonce, plaintext, associated_data)
    return nonce + ciphertext


def decrypt_packet(
    session_key: bytes,
    data: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """Decrypt a packet produced by encrypt_packet() and verify its Poly1305 auth tag."""
    if len(session_key) != SESSION_KEY_SIZE:
        raise ValueError(
            f"session_key must be {SESSION_KEY_SIZE} bytes, got {len(session_key)}"
        )
    if len(data) < NONCE_SIZE + TAG_SIZE:
        raise ValueError(
            f"Encrypted packet too short: {len(data)} < {NONCE_SIZE + TAG_SIZE}"
        )
    nonce = data[:NONCE_SIZE]
    ciphertext = data[NONCE_SIZE:]
    aead = ChaCha20Poly1305(session_key)
    return aead.decrypt(nonce, ciphertext, associated_data)
