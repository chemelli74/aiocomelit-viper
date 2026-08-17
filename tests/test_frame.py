from __future__ import annotations

import pytest

from aiocomelit_viper.exceptions import ProtocolError
from aiocomelit_viper.protocol.frame import ViperFrame, payload_length


def test_frame_matches_rust_command_make_fixture() -> None:
    frame = ViperFrame(b"AA", (1, 2))
    assert frame.to_bytes() == bytes.fromhex("00060200010200004141")


def test_frame_uses_little_endian_length() -> None:
    frame = ViperFrame(b"A" * 367, (1, 2))
    assert frame.to_bytes()[2:4] == bytes((111, 1))
    assert payload_length(frame.to_bytes()[:8]) == 367


def test_frame_rejects_invalid_reserved_header() -> None:
    with pytest.raises(ProtocolError, match="invalid VIPER"):
        ViperFrame.from_parts(b"\x00\x06\x02\x00\x01\x02\xff\x00", b"AA")
