"""Concrete CTPP byte sequences ported from grdw/viper-client."""

from __future__ import annotations

import secrets

from aiocomelit_viper.exceptions import ProtocolError
from aiocomelit_viper.protocol.command import channel_close, channel_open, make

HS_TEMPLATE = bytes((
    0xC0, 0x18, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x11, 0x00, 0x40,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x00, 0x10, 0x0E, 0x00, 0x00, 0x00, 0x00,
))
OPEN_DOOR_TEMPLATE = bytes((
    0xC0, 0x18, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x28, 0x00, 0x01,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
    0x01, 0x20, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x49, 0x49,
))
ACK_TEMPLATE = bytes((0xFF, 0x18, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00))
TAIL_TEMPLATE = bytes((
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0x00, 0x00,
))


def _random_bytes(size: int) -> bytes:
    # Rust's Uniform::from(0x01..0x80): 0x01 through 0x7f.
    return bytes(secrets.randbelow(0x7F) + 1 for _ in range(size))


def _put(buffer: bytearray, offset: int, value: bytes) -> None:
    if offset < 0 or offset + len(value) > len(buffer):
        raise ProtocolError("CTPP field exceeds the proven template boundary")
    buffer[offset : offset + len(value)] = value


class CTPPChannel:
    """Stateful generator for the reference CTPP exchange."""

    def __init__(self, control: tuple[int, int], *, bitmask: bytes | None = None) -> None:
        self.control = control
        self.bitmask = bytearray(_random_bytes(4) if bitmask is None else bitmask)
        if len(self.bitmask) != 4:
            raise ProtocolError("CTPP bitmask must contain four bytes")

    def open(self, subdevice: str) -> bytes:
        return channel_open("CTPP", self.control, subdevice.encode("ascii"))

    def close(self) -> bytes:
        return channel_close(self.control)

    def connect_handshake(self, address_1: str, address_2: str, *, random: bytes | None = None) -> bytes:
        request = bytearray(HS_TEMPLATE + TAIL_TEMPLATE)
        _put(request, 2, self.bitmask)
        random = _random_bytes(2) if random is None else random
        if len(random) != 2:
            raise ProtocolError("CTPP handshake random field must be two bytes")
        _put(request, 10, random)
        first, second = address_1.encode("ascii"), address_2.encode("ascii")
        _put(request, 12, first)
        _put(request, 32, first)
        _put(request, 42, second)
        return make(bytes(request), self.control)

    def confirm_handshake(self, response: bytes) -> bool:
        return len(response) >= 6 and response[0] == 0x60 and self.confirm(response)

    def confirm(self, response: bytes) -> bool:
        if len(response) < 6:
            return False
        return (
            (self.bitmask[0] + 0x80) & 0xFF == response[2]
            and self.bitmask[1] == response[3]
            and self.bitmask[2] == (response[5] - 1) & 0xFF
            and self.bitmask[3] == response[4]
        )

    def ack(self, prefix: int, address_1: str, address_2: str) -> bytes:
        if not 0 <= prefix <= 0xFF:
            raise ProtocolError("CTPP ACK prefix must be one byte")
        if prefix == 0:
            self.bitmask[3] = (self.bitmask[3] + 1) & 0xFF
        request = bytearray(ACK_TEMPLATE + TAIL_TEMPLATE)
        _put(request, 0, bytes((prefix,)))
        _put(request, 2, self.bitmask)
        _put(request, 12, address_1.encode("ascii"))
        _put(request, 22, address_2.encode("ascii"))
        return make(bytes(request), self.control)

    def link_actuators(self, actuator_1: str, actuator_2: str, *, bitmask: bytes | None = None, random: bytes | None = None) -> bytes:
        self.bitmask[:] = _random_bytes(4) if bitmask is None else bitmask
        if len(self.bitmask) != 4:
            raise ProtocolError("CTPP bitmask must contain four bytes")
        random = _random_bytes(4) if random is None else random
        if len(random) != 4:
            raise ProtocolError("CTPP actuator random field must be four bytes")
        request = bytearray(OPEN_DOOR_TEMPLATE + TAIL_TEMPLATE)
        first, second = actuator_1.encode("ascii"), actuator_2.encode("ascii")
        _put(request, 2, self.bitmask)
        _put(request, 10, first)
        _put(request, 20, second)
        _put(request, 32, random)
        _put(request, 36, first)
        _put(request, 52, first)
        _put(request, 62, second)
        return make(bytes(request), self.control)
