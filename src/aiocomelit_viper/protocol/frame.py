"""VIPER's proven eight-byte TCP frame envelope."""

from __future__ import annotations

from dataclasses import dataclass

from aiocomelit_viper.exceptions import ProtocolError

HEADER_SIZE = 8
MAX_PAYLOAD_SIZE = 0xFFFF


@dataclass(frozen=True, slots=True)
class ViperFrame:
    """A VIPER TCP frame, including its two control bytes."""

    payload: bytes
    control: tuple[int, int] = (0, 0)

    def __post_init__(self) -> None:
        if len(self.payload) > MAX_PAYLOAD_SIZE:
            raise ProtocolError("VIPER payload exceeds the 16-bit length field")
        if len(self.control) != 2 or any(not 0 <= value <= 0xFF for value in self.control):
            raise ProtocolError("control must contain exactly two bytes")

    def to_bytes(self) -> bytes:
        """Return the Rust-reference-compatible wire representation."""
        return bytes((0x00, 0x06)) + len(self.payload).to_bytes(2, "little") + bytes(
            self.control
        ) + b"\x00\x00" + self.payload

    @classmethod
    def from_parts(cls, header: bytes, payload: bytes) -> ViperFrame:
        """Validate an envelope and construct its frame."""
        if len(header) != HEADER_SIZE:
            raise ProtocolError("VIPER header must be eight bytes")
        if header[0:2] != b"\x00\x06" or header[6:8] != b"\x00\x00":
            raise ProtocolError("invalid VIPER frame header")
        expected = int.from_bytes(header[2:4], "little")
        if len(payload) != expected:
            raise ProtocolError(f"frame length is {len(payload)}, expected {expected}")
        return cls(payload=payload, control=(header[4], header[5]))


def payload_length(header: bytes) -> int:
    """Extract the Rust `Command::buffer_length` field."""
    if len(header) != HEADER_SIZE:
        raise ProtocolError("VIPER header must be eight bytes")
    return int.from_bytes(header[2:4], "little")
