from __future__ import annotations

from aiocomelit_viper.protocol.ctpp import CTPPChannel


def test_handshake_is_byte_for_byte_template_fixture() -> None:
    channel = CTPPChannel((1, 2), bitmask=bytes.fromhex("42702f50"))
    assert channel.connect_handshake("SB0000062", "SB000006", random=b"\x11\x22") == bytes.fromhex(
        "0006340001020000c01842702f5000110040112253423030303030363200100e00000000"
        "ffffffff5342303030303036320053423030303030360000"
    )


def test_ack_tick_and_non_tick_match_rust_offsets() -> None:
    channel = CTPPChannel((1, 2), bitmask=bytes.fromhex("42702f50"))
    first = channel.ack(0, "SB0000062", "SB000006")
    assert first == bytes.fromhex(
        "0006200001020000001842702f510000ffffffff5342303030303036320053423030303030360000"
    )
    second = channel.ack(0x20, "SB0000062", "SB000006")
    assert second[10:14] == first[10:14]
    assert second[8:10] == b"\x20\x18"


def test_handshake_confirmation_fixture() -> None:
    channel = CTPPChannel((1, 2), bitmask=bytes.fromhex("42702f50"))
    assert channel.confirm_handshake(bytes.fromhex("6018c2705030"))
    assert not channel.confirm_handshake(bytes.fromhex("0018c2705030"))
    assert not channel.confirm_handshake(bytes.fromhex("6018c1705030"))


def test_link_actuators_byte_for_byte_template_fixture() -> None:
    channel = CTPPChannel((1, 2), bitmask=b"\x01\x02\x03\x04")
    message = channel.link_actuators(
        "SB0000062", "SB000006", bitmask=b"\x10\x20\x30\x40", random=b"\xaa\xbb\xcc\xdd"
    )
    assert message == bytes.fromhex(
        "0006480001020000c018102030400028000153423030303030363200534230303030303600000120"
        "aabbccdd534230303030303632004949ffffffff5342303030303036320053423030303030360000"
    )
