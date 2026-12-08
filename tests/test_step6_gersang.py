"""Unit tests for the real GersangParser plugin (ports 4011 & 8000 S2C + C2S XOR)."""

from __future__ import annotations

import unittest

from core.events import ChatEvent, CombatEvent, MarketEvent
from core.parser import GersangParser, default_parser_registry, is_gersang_movement_frame
from core.reassembler import ReassembledFrame, StreamKey


def make_frame(
    hex_str: str,
    *,
    src_port: int,
    dst_port: int,
    direction: str,
    ts: float = 1000.0,
) -> ReassembledFrame:
    return ReassembledFrame(
        timestamp=ts,
        stream_key=StreamKey("211.233.83.98", src_port, "192.168.0.5", dst_port)
        if direction == "S2C"
        else StreamKey("192.168.0.5", src_port, "211.233.83.98", dst_port),
        protocol="TCP",
        payload=bytes.fromhex(hex_str),
        direction=direction,  # type: ignore[arg-type]
    )


class TestGersangParser(unittest.TestCase):
    def test_plugin_registered(self) -> None:
        self.assertIn("gersang", default_parser_registry.available_parsers())
        parser = default_parser_registry.create("gersang")
        self.assertIsInstance(parser, GersangParser)

    def test_port_4011_register_chat_and_shout(self) -> None:
        parser = GersangParser()

        # C2S 0x0001 character registration ("샤빠")
        reg_frame = make_frame(
            "110001001db96f0000000500bbfebafc00",
            src_port=54549,
            dst_port=4011,
            direction="C2S",
        )
        self.assertEqual(parser.parse(reg_frame), [])
        self.assertEqual(parser.player_name, "샤빠")

        # S2C 0x000C normal chat ("아마복서: 안녕하세요 ㅋㅋ")
        chat_frame = make_frame(
            "25000c00b1916f000900bec6b8b6bab9bcad001000bec8b3e7c7cfbcbcbfe420a4bba4bb00",
            src_port=4011,
            dst_port=54549,
            direction="S2C",
        )
        events = parser.parse(chat_frame)
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0], ChatEvent)
        assert isinstance(events[0], ChatEvent)
        self.assertEqual(events[0].sender_name, "아마복서")
        self.assertEqual(events[0].message, "안녕하세요 ㅋㅋ")

        # S2C 0x000E trade shout with price -> emits ChatEvent + MarketEvent
        name_b = "거상상인".encode("cp949") + b"\x00"
        msg_b = "0봉인의돌 1.8억 팝니다".encode("cp949") + b"\x00"
        body = (
            (12345).to_bytes(4, "little")
            + len(name_b).to_bytes(2, "little")
            + name_b
            + len(msg_b).to_bytes(2, "little")
            + msg_b
        )
        total = (4 + len(body)).to_bytes(2, "little") + (0x000E).to_bytes(2, "little") + body
        shout_frame = make_frame(total.hex(), src_port=4011, dst_port=54549, direction="S2C")
        shout_events = parser.parse(shout_frame)
        self.assertEqual(len(shout_events), 2)
        self.assertIsInstance(shout_events[0], ChatEvent)
        self.assertIsInstance(shout_events[1], MarketEvent)
        assert isinstance(shout_events[1], MarketEvent)
        self.assertEqual(shout_events[1].item_name, "봉인의돌")
        self.assertEqual(shout_events[1].unit_price, 180_000_000)

    def test_port_8000_movement_clock_battle_and_c2s_kills(self) -> None:
        parser = GersangParser()

        # Movement update (0x03EE) now emits real-time FieldRadarEvent with ULEB128 coords
        move_frame = make_frame(
            "100000ee03000001ec8c02f4089b0500",
            src_port=8000,
            dst_port=54548,
            direction="S2C",
        )
        self.assertTrue(is_gersang_movement_frame(move_frame))
        move_events = parser.parse(move_frame)
        self.assertEqual(len(move_events), 1)
        self.assertEqual(move_events[0].event_type, "field_radar")
        self.assertEqual((move_events[0].monsters[0].x, move_events[0].monsters[0].y), (1140, 667))

        # In-game clock (0x2711 -> 1511-02-07 19:00)
        clock_frame = make_frame(
            "1b000011270000e7050000020000000700000013000000eac72656",
            src_port=8000,
            dst_port=54548,
            direction="S2C",
        )
        parser.parse(clock_frame)
        self.assertEqual(parser.last_clock, (1511, 2, 7, 19))

        # Battle start enemy kind (0x044E -> enemy ID 0x194D = 6477)
        battle_enemy = make_frame(
            "2300004e040000010000004d1900000000000000000000000000000000000000000000",
            src_port=8000,
            dst_port=54548,
            direction="S2C",
        )
        parser.parse(battle_enemy)

        # Constructed valid 116-byte C2S XOR packet carrying 2 monster kills (0x2043)
        # Uses verified internal masks: attacker_slot ^ 0x07F0, monster_kind/slot ^ 0x07FD
        key = b"gerAksang54876321"
        dec = bytearray(112)
        # Record 1 at offset 28: slot 0 kills monster 6477 at enemy_slot 4
        dec[28:32] = (0x2043).to_bytes(4, "little")
        dec[36:40] = (0 ^ 0x07F0).to_bytes(4, "little")
        dec[44:48] = (6477 ^ 0x07FD).to_bytes(4, "little")
        dec[56:60] = (4 ^ 0x07FD).to_bytes(4, "little")
        dec[60:64] = (105 ^ 0x07FD).to_bytes(4, "little")
        # Record 2 at offset 72: slot 0 kills monster 6477 at enemy_slot 6
        dec[72:76] = (0x2043).to_bytes(4, "little")
        dec[80:84] = (0 ^ 0x07F0).to_bytes(4, "little")
        dec[88:92] = (6477 ^ 0x07FD).to_bytes(4, "little")
        dec[100:104] = (6 ^ 0x07FD).to_bytes(4, "little")
        dec[104:108] = (107 ^ 0x07FD).to_bytes(4, "little")
        enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(dec))
        wire = (116).to_bytes(2, "little") + b"\x4A" + enc + b"\x00"

        kill_frame = make_frame(wire.hex(), src_port=54548, dst_port=8000, direction="C2S")
        kill_events = parser.parse(kill_frame)
        self.assertEqual(len(kill_events), 2)
        self.assertTrue(all(isinstance(e, CombatEvent) for e in kill_events))
        assert isinstance(kill_events[0], CombatEvent) and isinstance(kill_events[1], CombatEvent)
        self.assertIn("#5", kill_events[0].target_name)
        self.assertIn("#7", kill_events[1].target_name)
        self.assertIn("6477", kill_events[0].target_name)

        # Post-battle item drop packet (S2C 0x2777 — emits DropEvent only, no inflated gold)
        import struct

        drop_body = bytearray(82)
        struct.pack_into("<IIIII", drop_body, 0, 1, 1, 62, 0, 3278)
        struct.pack_into("<II", drop_body, 50, 6843, 1)
        drop_wire = struct.pack("<HBI", 7 + len(drop_body), 0, 0x2777) + bytes(drop_body)
        drop_frame = make_frame(drop_wire.hex(), src_port=8000, dst_port=54548, direction="S2C")
        drop_events = parser.parse(drop_frame)
        self.assertEqual(len(drop_events), 1)
        self.assertEqual(drop_events[0].event_type, "drop")
        self.assertEqual(drop_events[0].item_id, 6843)  # type: ignore[union-attr]

    def test_port_8000_market_listings_0x321f(self) -> None:
        import struct

        parser = GersangParser()
        seller = "박덕룡".encode("cp949").ljust(16, b"\x00")
        rec1 = struct.pack("<IIIIQ", 12306289, 4958, 22, 0, 1_000_000) + seller + b"\x00" * 8
        seller2 = "새우구이".encode("cp949").ljust(16, b"\x00")
        rec2 = struct.pack("<IIIIQ", 12306285, 4958, 80, 0, 1_300_000) + seller2 + b"\x00" * 8

        body = struct.pack("<HH", 0x02FF, 2) + rec1 + rec2
        wire = struct.pack("<HBI", 7 + len(body), 0, 0x321F) + body
        frame = make_frame(wire.hex(), src_port=8000, dst_port=54548, direction="S2C")

        events = parser.parse(frame)
        self.assertEqual(len(events), 2)
        self.assertTrue(all(isinstance(e, MarketEvent) for e in events))
        assert isinstance(events[0], MarketEvent) and isinstance(events[1], MarketEvent)
        self.assertEqual(events[0].item_id, 4958)
        self.assertEqual(events[0].unit_price, 1_000_000)
        self.assertEqual(events[0].quantity, 22)
        self.assertEqual(events[0].seller_name, "박덕룡")
        self.assertEqual(events[1].unit_price, 1_300_000)
        self.assertEqual(events[1].seller_name, "새우구이")


if __name__ == "__main__":
    unittest.main()
