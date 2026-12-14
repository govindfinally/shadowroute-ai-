"""Automated test suite for Phase 1 (VPN Protocol Framing + Crypto)."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from vpn.crypto import (
    NONCE_SIZE,
    SESSION_KEY_SIZE,
    decrypt_packet,
    derive_session_key,
    encrypt_packet,
    generate_ephemeral_keypair,
    generate_identity_keypair,
    sign_data,
    verify_signature,
)
from vpn.protocol import Frame, MessageType, ProtocolError


# --- Protocol Framing Tests ---


def test_frame_encode_decode_roundtrip():
    original = Frame(msg_type=MessageType.DATA, payload=b"hello-encrypted-world")
    raw = original.encode()
    decoded = Frame.decode(raw)
    assert decoded == original


def test_frame_rejects_bad_magic():
    bad = b"XX\x01\x05\x00\x00\x00\x02hi"
    with pytest.raises(ProtocolError):
        Frame.decode(bad)


# --- Crypto Tests ---


def test_generate_identity_keypair():
    kp1 = generate_identity_keypair()
    kp2 = generate_identity_keypair()
    assert len(kp1.private_bytes) == 32
    assert len(kp1.public_bytes) == 32
    assert kp1.private_bytes != kp2.private_bytes
    assert kp1.public_bytes != kp2.public_bytes


def test_ed25519_sign_and_verify():
    kp = generate_identity_keypair()
    msg = b"handshake-challenge-nonce"
    sig = sign_data(kp.private_bytes, msg)
    assert len(sig) == 64
    assert verify_signature(kp.public_bytes, sig, msg) is True
    assert verify_signature(kp.public_bytes, sig, b"tampered-message") is False


def test_generate_ephemeral_keypair():
    kp1 = generate_ephemeral_keypair()
    kp2 = generate_ephemeral_keypair()
    assert len(kp1.private_bytes) == 32
    assert len(kp1.public_bytes) == 32
    assert kp1.private_bytes != kp2.private_bytes


def test_ecdh_session_key_agreement():
    client = generate_ephemeral_keypair()
    server = generate_ephemeral_keypair()
    salt = b"handshake-salt-123"

    client_key = derive_session_key(client.private_bytes, server.public_bytes, salt=salt)
    server_key = derive_session_key(server.private_bytes, client.public_bytes, salt=salt)

    assert len(client_key) == SESSION_KEY_SIZE
    assert client_key == server_key

    other_key = derive_session_key(client.private_bytes, server.public_bytes, salt=b"other")
    assert other_key != client_key


def test_encrypt_decrypt_roundtrip_and_nonce_uniqueness():
    client = generate_ephemeral_keypair()
    server = generate_ephemeral_keypair()
    key = derive_session_key(client.private_bytes, server.public_bytes)

    plaintext = b"secret vpn tunnel payload"
    aad = b"NV\x01\x05lease-42"

    ct1 = encrypt_packet(key, plaintext, associated_data=aad)
    ct2 = encrypt_packet(key, plaintext, associated_data=aad)

    assert ct1 != ct2
    assert ct1[:NONCE_SIZE] != ct2[:NONCE_SIZE]
    assert decrypt_packet(key, ct1, associated_data=aad) == plaintext
    assert decrypt_packet(key, ct2, associated_data=aad) == plaintext


def test_decrypt_detects_tampering_and_bad_aad():
    key = b"\x11" * SESSION_KEY_SIZE
    aad = b"header-v1"
    encrypted = bytearray(encrypt_packet(key, b"do not tamper", associated_data=aad))

    encrypted[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt_packet(key, bytes(encrypted), associated_data=aad)

    valid = encrypt_packet(key, b"do not tamper", associated_data=aad)
    with pytest.raises(InvalidTag):
        decrypt_packet(key, valid, associated_data=b"tampered-header")


def test_crypto_input_validation():
    with pytest.raises(ValueError):
        encrypt_packet(b"too-short", b"hello")
    with pytest.raises(ValueError):
        decrypt_packet(b"\x11" * SESSION_KEY_SIZE, b"short")

