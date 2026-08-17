"""Async TCP transport and minimal local VIPER client."""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Mapping
from typing import Any, Self

from aiocomelit_viper.exceptions import (
    ConnectionClosedError,
    HandshakeError,
    TransportError,
    ViperTimeoutError,
)
from aiocomelit_viper.models import VIPER_TCP_PORT
from aiocomelit_viper.protocol.command import channel_close, channel_open, decode_json, make
from aiocomelit_viper.protocol.ctpp import CTPPChannel
from aiocomelit_viper.protocol.frame import HEADER_SIZE, ViperFrame, payload_length


class AsyncViperTransport:
    """Serialised, framed asyncio transport for one VIPER TCP connection."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
        self._reader = reader
        self._writer = writer
        self._timeout = timeout
        self._lock = asyncio.Lock()
        self._closed = False

    @classmethod
    async def connect(cls, host: str, port: int = VIPER_TCP_PORT, timeout: float = 5.0) -> Self:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except TimeoutError as exc:
            raise ViperTimeoutError(f"connecting to {host}:{port} timed out") from exc
        except OSError as exc:
            raise TransportError(f"could not connect to {host}:{port}") from exc
        return cls(reader, writer, timeout)

    async def write(self, wire: bytes) -> None:
        """Write an already-framed protocol command."""
        if self._closed:
            raise TransportError("transport is closed")
        self._writer.write(wire)
        try:
            await asyncio.wait_for(self._writer.drain(), self._timeout)
        except TimeoutError as exc:
            raise ViperTimeoutError("writing VIPER frame timed out") from exc
        except (ConnectionError, OSError) as exc:
            raise TransportError("writing VIPER frame failed") from exc

    async def read_frame(self) -> ViperFrame:
        """Read exactly one VIPER envelope and payload."""
        if self._closed:
            raise TransportError("transport is closed")
        try:
            header = await asyncio.wait_for(self._reader.readexactly(HEADER_SIZE), self._timeout)
            payload = await asyncio.wait_for(self._reader.readexactly(payload_length(header)), self._timeout)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionClosedError("peer closed before a complete VIPER frame arrived") from exc
        except TimeoutError as exc:
            raise ViperTimeoutError("reading VIPER frame timed out") from exc
        return ViperFrame.from_parts(header, payload)

    async def execute(self, wire: bytes) -> ViperFrame:
        """Write a frame then read its reply without interleaving another request."""
        async with self._lock:
            await self.write(wire)
            return await self.read_frame()

    async def close(self) -> None:
        """Close cleanly; this remains safe if cancellation interrupts a caller."""
        if self._closed:
            return
        self._closed = True
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except (ConnectionError, OSError):
            pass


class ViperClient:
    """Minimal async client for established local VIPER TCP primitives."""

    def __init__(self, transport: AsyncViperTransport, control: tuple[int, int] | None = None) -> None:
        self._transport = transport
        self._control = control or (secrets.randbelow(0x7F) + 1, secrets.randbelow(0x7F) + 1)

    @classmethod
    async def connect(cls, host: str, port: int = VIPER_TCP_PORT, timeout: float = 5.0) -> Self:
        return cls(await AsyncViperTransport.connect(host, port, timeout))

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _next_control(self) -> tuple[int, int]:
        self._control = ((self._control[0] + 1) & 0xFF, self._control[1])
        return self._control

    async def open_channel(self, command: str, extra: bytes | None = None) -> bytes:
        """Open a known channel and return its raw, protocol-specific payload."""
        control = self._next_control()
        return (await self._transport.execute(channel_open(command, control, extra))).payload

    async def close_channel(self) -> bytes:
        """Close the current known channel using the latest control bytes."""
        return (await self._transport.execute(channel_close(self._control))).payload

    async def send(self, payload: bytes) -> bytes:
        """Send a proven raw channel payload with the current control bytes."""
        return (await self._transport.execute(make(payload, self._control))).payload

    async def request(self, channel: str, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        """Issue an established JSON channel exchange.

        The caller supplies payload fields because command-specific schemas remain
        deliberately unexpanded until independently verified.
        """
        await self.open_channel(channel)
        try:
            import json

            raw = await self.send(json.dumps(dict(payload), separators=(",", ":")).encode())
            return decode_json(raw)
        finally:
            await self.close_channel()

    async def open_door(
        self, subdevice: str, device_address: str, actuator_address: str
    ) -> None:
        """Execute the proven reference CTPP actuator sequence.

        All three addresses are supplied by the caller: no address-book
        interpretation or actuator selection is inferred by this library.
        """
        control = self._next_control()
        channel = CTPPChannel(control)
        await self._transport.execute(channel.open(subdevice))
        try:
            await self._transport.write(
                channel.connect_handshake(subdevice, device_address)
            )
            for _ in range(2):
                if channel.confirm_handshake((await self._transport.read_frame()).payload):
                    break
            else:
                raise HandshakeError("CTPP handshake was not confirmed in two replies")

            await self._transport.write(channel.ack(0x00, subdevice, device_address))
            await self._transport.write(channel.ack(0x20, subdevice, device_address))
            await self._transport.write(
                channel.link_actuators(actuator_address, subdevice)
            )
            if not channel.confirm((await self._transport.read_frame()).payload):
                raise HandshakeError("CTPP actuator command was not confirmed")
        finally:
            await self._transport.execute(channel.close())

    async def close(self) -> None:
        """Close the underlying TCP connection."""
        await self._transport.close()
