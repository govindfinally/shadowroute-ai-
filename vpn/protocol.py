"""Binary wire framing for the VPN (see docs_vpn/protocol_spec.md).

Frame layout (8-byte header + variable payload):
    [Magic: 2B ("NV")] [Version: 1B] [MsgType: 1B] [PayloadLen: 4B uint32] [Payload: N bytes]
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b"NV"
PROTOCOL_VERSION = 1
HEADER_FORMAT = "!2sBBI"  # Big-endian: 2s + 1B + 1B + 4B = 8 bytes
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PAYLOAD_SIZE = 1024 * 1024  # 1 MiB safety cap


class MessageType(IntEnum):
    HANDSHAKE_INIT = 1
    HANDSHAKE_RESP = 2
    LEASE_REQUEST = 3
    LEASE_GRANT = 4
    DATA = 5
    HEARTBEAT = 6
    CONTROL = 7
    ERROR = 255


class ProtocolError(ValueError):
    """Raised when a received wire frame is malformed or violates limits."""


@dataclass(frozen=True)
class Frame:
    msg_type: MessageType
    payload: bytes
    version: int = PROTOCOL_VERSION

    def header_bytes(self) -> bytes:
        """Return the 8-byte binary header (also used as AEAD Associated Data)."""
        return struct.pack(
            HEADER_FORMAT,
            MAGIC,
            self.version,
            int(self.msg_type),
            len(self.payload),
        )

    def encode(self) -> bytes:
        """Serialize this frame into raw wire bytes."""
        if len(self.payload) > MAX_PAYLOAD_SIZE:
            raise ProtocolError(
                f"Payload too large: {len(self.payload)} > {MAX_PAYLOAD_SIZE}"
            )
        return self.header_bytes() + self.payload

    @classmethod
    def decode_header(cls, header: bytes) -> tuple[int, MessageType, int]:
        """Parse and validate an 8-byte frame header -> (version, msg_type, payload_len)."""
        if len(header) != HEADER_SIZE:
            raise ProtocolError(f"Expected {HEADER_SIZE}-byte header, got {len(header)}")

        magic, version, raw_type, payload_len = struct.unpack(HEADER_FORMAT, header)
        if magic != MAGIC:
            raise ProtocolError(f"Invalid magic bytes: {magic!r}")
        if version != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {version}")
        if payload_len > MAX_PAYLOAD_SIZE:
            raise ProtocolError(f"Payload length {payload_len} exceeds max {MAX_PAYLOAD_SIZE}")

        try:
            msg_type = MessageType(raw_type)
        except ValueError as exc:
            raise ProtocolError(f"Unknown message type: {raw_type}") from exc

        return version, msg_type, payload_len

    @classmethod
    def decode(cls, raw: bytes) -> Frame:
        """Decode a complete single frame from a bytes buffer."""
        if len(raw) < HEADER_SIZE:
            raise ProtocolError("Buffer shorter than header size")
        version, msg_type, payload_len = cls.decode_header(raw[:HEADER_SIZE])
        expected_total = HEADER_SIZE + payload_len
        if len(raw) != expected_total:
            raise ProtocolError(
                f"Frame length mismatch: expected {expected_total}, got {len(raw)}"
            )
        return cls(msg_type=msg_type, payload=raw[HEADER_SIZE:], version=version)


async def read_frame(reader: asyncio.StreamReader) -> Frame:
    """Read one complete length-prefixed Frame from an asyncio StreamReader."""
    header = await reader.readexactly(HEADER_SIZE)
    version, msg_type, payload_len = Frame.decode_header(header)
    payload = await reader.readexactly(payload_len) if payload_len > 0 else b""
    return Frame(msg_type=msg_type, payload=payload, version=version)


async def write_frame(writer: asyncio.StreamWriter, frame: Frame) -> None:
    """Write one Frame to an asyncio StreamWriter and flush."""
    writer.write(frame.encode())
    await writer.drain()

