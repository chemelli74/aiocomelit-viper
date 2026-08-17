"""Known VIPER TCP command encodings from grdw/viper-client."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from aiocomelit_viper.exceptions import ProtocolError
from aiocomelit_viper.protocol.frame import ViperFrame

OPEN = bytes((0xCD, 0xAB, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00))
CLOSE = bytes((0xEF, 0x01, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00))


def _control(control: tuple[int, int]) -> tuple[int, int]:
    if len(control) != 2 or any(not 0 <= value <= 0xFF for value in control):
        raise ProtocolError("control must contain exactly two bytes")
    return control


def make(payload: bytes, control: tuple[int, int]) -> bytes:
    """Wrap a command payload in the exact eight-byte VIPER envelope."""
    return ViperFrame(payload, _control(control)).to_bytes()


def channel_open(command: str, control: tuple[int, int], extra: bytes | None = None) -> bytes:
    """Build Rust `Command::channel`, including its NUL-terminated tail."""
    encoded = command.encode("ascii")
    if extra is None:
        tail = b"\x00"
    else:
        if len(extra) + 1 > 0xFF:
            raise ProtocolError("channel extra data is too long")
        tail = bytes((0, 0, len(extra) + 1, 0, 0, 0)) + extra + b"\x00"
    return make(OPEN + encoded + bytes(_control(control)) + tail, (0, 0))


def channel_close(control: tuple[int, int]) -> bytes:
    """Build Rust `Command::close`."""
    return make(CLOSE + bytes(_control(control)), (0, 0))


def json_request(command: str, message_id: int, **fields: Any) -> bytes:
    """Encode the JSON payload format used by the known non-CTPP channels."""
    if not 0 <= message_id <= 0xFF:
        raise ProtocolError("message_id must fit in one byte")
    body: dict[str, Any] = {
        "message": command,
        "message-type": "request",
        "message-id": message_id,
    }
    body.update(fields)
    return json.dumps(body, separators=(",", ":")).encode()


def request(command: str, control: tuple[int, int], message_id: int, **fields: Any) -> bytes:
    """Build a framed known JSON request."""
    return make(json_request(command, message_id, **fields), control)


def decode_json(payload: bytes) -> Mapping[str, Any]:
    """Decode a JSON channel response without claiming an unproven schema."""
    try:
        value = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ProtocolError("invalid JSON response") from exc
    if not isinstance(value, dict):
        raise ProtocolError("JSON response must be an object")
    return value
