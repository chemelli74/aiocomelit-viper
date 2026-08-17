from __future__ import annotations

from aiocomelit_viper.protocol.command import channel_close, channel_open, make


def test_channel_open_matches_rust_fixture() -> None:
    assert channel_open("UCFG", (1, 2)) == bytes.fromhex(
        "00060f0000000000cdab01000700000055434647010200"
    )


def test_ctpp_channel_open_matches_rust_fixture() -> None:
    message = channel_open("CTPP", (1, 2), b"SB0000062")
    assert message == bytes.fromhex(
        "00061e0000000000cdab01000700000043545050010200000a00000053423030303030363200"
    )


def test_close_matches_rust_fixture() -> None:
    assert channel_close((1, 2)) == bytes.fromhex("00060a0000000000ef010300020000000102")


def test_make_sets_control_in_header() -> None:
    assert make(b"AA", (1, 2)) == bytes.fromhex("00060200010200004141")
