"""Chameleon Pluggable Transport Layer (Phase 2).

Decouples the VPN's inner encrypted protocol from the outer wire carrier so the
same VPN session logic can run over:
  - "tcp": Raw length-prefixed TCP stream (lowest overhead)
  - "ws":  RFC 6455 WebSocket binary carrier over HTTP/1.1 Upgrade (firewall-friendly)

Both carriers expose the exact same `TransportChannel` interface (`send_frame`,
`recv_frame`, `close`), enabling live transport morphing without changing upper layers.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import struct
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable

from vpn.protocol import Frame, MAX_PAYLOAD_SIZE, ProtocolError, read_frame, write_frame

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OPCODE_BINARY = 0x2
WS_OPCODE_CLOSE = 0x8


class TransportError(Exception):
    """Raised on transport connection or framing errors."""


class TransportChannel(ABC):
    """Unified async interface for any Chameleon VPN carrier."""

    transport_name: str

    @abstractmethod
    async def send_frame(self, frame: Frame) -> None:
        """Send one VPN Frame over this carrier."""

    @abstractmethod
    async def recv_frame(self) -> Frame:
        """Receive one VPN Frame from this carrier."""

    @abstractmethod
    async def close(self) -> None:
        """Gracefully close the underlying connection."""


# ---------------------------------------------------------------------------
# Carrier 1: Raw TCP Transport
# ---------------------------------------------------------------------------


class RawTCPChannel(TransportChannel):
    """Direct length-prefixed binary frames over TCP."""

    transport_name = "tcp"

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    async def send_frame(self, frame: Frame) -> None:
        await write_frame(self._writer, frame)

    async def recv_frame(self) -> Frame:
        return await read_frame(self._reader)

    async def close(self) -> None:
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Carrier 2: WebSocket Binary Carrier (Zero-Dependency RFC 6455)
# ---------------------------------------------------------------------------


def _ws_accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key.strip() + WS_MAGIC_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _apply_ws_mask(data: bytes, mask: bytes) -> bytes:
    return bytes(b ^ mask[i & 3] for i, b in enumerate(data))


class WebSocketChannel(TransportChannel):
    """Encapsulates VPN Frames inside RFC 6455 binary WebSocket frames."""

    transport_name = "ws"

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        is_client: bool,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._is_client = is_client

    async def send_frame(self, frame: Frame) -> None:
        payload = frame.encode()
        length = len(payload)
        first_byte = 0x80 | WS_OPCODE_BINARY  # FIN=1, binary opcode
        mask_bit = 0x80 if self._is_client else 0x00

        header = bytearray([first_byte])
        if length < 126:
            header.append(mask_bit | length)
        elif length < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", length))

        if self._is_client:
            mask = os.urandom(4)
            header.extend(mask)
            payload = _apply_ws_mask(payload, mask)

        self._writer.write(bytes(header) + payload)
        await self._writer.drain()

    async def recv_frame(self) -> Frame:
        head = await self._reader.readexactly(2)
        opcode = head[0] & 0x0F
        if opcode == WS_OPCODE_CLOSE:
            raise asyncio.IncompleteReadError(b"", 2)
        if opcode != WS_OPCODE_BINARY:
            raise TransportError(f"Unexpected WebSocket opcode: {opcode}")

        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self._reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._reader.readexactly(8))[0]

        if length > MAX_PAYLOAD_SIZE + 64:
            raise ProtocolError(f"WebSocket frame too large: {length}")

        mask = await self._reader.readexactly(4) if masked else b""
        raw = await self._reader.readexactly(length) if length > 0 else b""
        if masked:
            raw = _apply_ws_mask(raw, mask)

        return Frame.decode(raw)

    async def close(self) -> None:
        try:
            self._writer.write(bytes([0x80 | WS_OPCODE_CLOSE, 0x00]))
            await self._writer.drain()
        except Exception:
            pass
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except Exception:
            pass


async def _ws_client_upgrade(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int
) -> WebSocketChannel:
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET /vpn-ws HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    writer.write(req)
    await writer.drain()

    raw_resp = await reader.readuntil(b"\r\n\r\n")
    lines = raw_resp.decode("ascii", errors="replace").split("\r\n")
    if not lines or "101" not in lines[0]:
        raise TransportError(f"WebSocket upgrade failed: {lines[0] if lines else 'empty'}")

    expected_accept = _ws_accept_key(ws_key)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if headers.get("sec-websocket-accept") != expected_accept:
        raise TransportError("Invalid Sec-WebSocket-Accept header from server")

    return WebSocketChannel(reader, writer, is_client=True)


async def _ws_server_upgrade(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> WebSocketChannel:
    raw_req = await reader.readuntil(b"\r\n\r\n")
    lines = raw_req.decode("ascii", errors="replace").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    ws_key = headers.get("sec-websocket-key")
    if not ws_key:
        raise TransportError("Missing Sec-WebSocket-Key in upgrade request")

    accept = _ws_accept_key(ws_key)
    resp = (
        f"HTTP/1.1 101 Switching Protocols\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()
    return WebSocketChannel(reader, writer, is_client=False)


# ---------------------------------------------------------------------------
# Unified Factory Functions
# ---------------------------------------------------------------------------


async def connect_transport(mode: str, host: str, port: int) -> TransportChannel:
    """Connect to a VPN server using the requested Chameleon transport ('tcp' or 'ws')."""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        if mode == "tcp":
            return RawTCPChannel(reader, writer)
        if mode == "ws":
            return await _ws_client_upgrade(reader, writer, host, port)
        raise TransportError(f"Unsupported transport mode: {mode!r}")
    except Exception:
        writer.close()
        raise


async def start_transport_server(
    mode: str,
    host: str,
    port: int,
    on_channel: Callable[[TransportChannel], Awaitable[None]],
) -> asyncio.Server:
    """Start an asyncio server speaking the requested Chameleon transport ('tcp' or 'ws')."""
    if mode not in ("tcp", "ws"):
        raise TransportError(f"Unsupported transport mode: {mode!r}")

    async def _handle_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        channel: TransportChannel | None = None
        try:
            if mode == "tcp":
                channel = RawTCPChannel(reader, writer)
            else:
                channel = await _ws_server_upgrade(reader, writer)
            await on_channel(channel)
        except Exception:
            pass
        finally:
            if channel is not None:
                await channel.close()
            else:
                writer.close()

    return await asyncio.start_server(_handle_raw, host, port)
