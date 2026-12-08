"""Step 2 verification tests: Event models, BaseParser/Registry, MockParser, and Worker Pipeline."""

from __future__ import annotations

import queue
import unittest

from core.capture import TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, CapturedPacket
from core.events import (
    CombatEvent,
    DropEvent,
    MarketEvent,
    PacketEvent,
    UnknownPacketEvent,
)
from core.parser import (
    BinaryReader,
    BinaryWriter,
    MockOpcode,
    MockPacketBuilder,
    MockParser,
    OpcodeRegistry,
    PacketParseError,
    StreamParserWorker,
    default_parser_registry,
)
from core.reassembler import ReassembledFrame, StreamKey, TcpStreamReassembler


def wrap_reassembled(payload: bytes, *, direction: str = "S2C", ts: float = 100.0) -> ReassembledFrame:
    return ReassembledFrame(
        timestamp=ts,
        stream_key=StreamKey("203.0.113.10", 10000, "192.168.0.5", 54321),
        protocol="TCP",
        payload=payload,
        direction=direction,  # type: ignore[arg-type]
    )


class TestBinaryHelpersAndRegistry(unittest.TestCase):
    def test_binary_writer_and_reader_roundtrip(self) -> None:
        raw = (
            BinaryWriter("<")
            .write_u8(255)
            .write_bool(True)
            .write_u16(0x1234)
            .write_u32(123456789)
            .write_u64(9_876_543_210)
            .write_lp_string("봉인의돌")
            .to_bytes()
        )
        reader = BinaryReader(raw, endian="<")
        self.assertEqual(reader.read_u8(), 255)
        self.assertTrue(reader.read_bool())
        self.assertEqual(reader.read_u16(), 0x1234)
        self.assertEqual(reader.read_u32(), 123456789)
        self.assertEqual(reader.read_u64(), 9_876_543_210)
        self.assertEqual(reader.read_lp_string(), "봉인의돌")
        self.assertTrue(reader.eof)

        with self.assertRaises(PacketParseError):
            reader.read_u8()

    def test_opcode_registry_direction_and_remap(self) -> None:
        reg = OpcodeRegistry()
        called: list[str] = []

        @reg.register(0x0100)
        def wildcard_handler(frame: ReassembledFrame, body: bytes) -> None:
            called.append("wildcard")
            return None

        @reg.register(0x0100, direction="S2C")
        def s2c_handler(frame: ReassembledFrame, body: bytes) -> None:
            called.append("s2c")
            return None

        # Direction-specific handler wins over wildcard
        h_s2c = reg.resolve(0x0100, "S2C")
        h_c2s = reg.resolve(0x0100, "C2S")
        self.assertIsNotNone(h_s2c)
        self.assertIsNotNone(h_c2s)
        assert h_s2c is not None and h_c2s is not None
        dummy_frame = wrap_reassembled(b"")
        h_s2c(dummy_frame, b"")
        h_c2s(dummy_frame, b"")
        self.assertEqual(called, ["s2c", "wildcard"])

        # Remapping opcode moves handler cleanly
        self.assertTrue(reg.remap_opcode(0x0100, 0x0999, direction="S2C"))
        self.assertIs(reg.resolve(0x0999, "S2C"), s2c_handler)
        self.assertIs(reg.resolve(0x0100, "S2C"), wildcard_handler)

    def test_parser_plugin_registry(self) -> None:
        self.assertIn("mock", default_parser_registry.available_parsers())
        parser = default_parser_registry.create("mock")
        self.assertIsInstance(parser, MockParser)

        with self.assertRaises(KeyError):
            default_parser_registry.create("nonexistent_game_parser")


class TestMockParser(unittest.TestCase):
    def test_parse_combat_drop_and_market_events(self) -> None:
        parser = MockParser()

        combat_raw = MockPacketBuilder.build_combat_packet(
            damage=52000,
            exp_gained=150000,
            gold_gained=42000,
            is_critical=True,
            source_name="각성궁기",
            target_name="염라대왕",
            skill_name="천벌화시",
        )
        drop_raw = MockPacketBuilder.build_drop_packet(
            item_id=50012,
            item_name="봉인의돌",
            quantity=2,
            unit_value=18_500_000,
            monster_name="염라대왕",
            rarity="epic",
        )
        market_raw = MockPacketBuilder.build_market_packet(
            item_id=50012,
            item_name="봉인의돌",
            unit_price=19_000_000,
            quantity=3,
            seller_name="한양거상",
            market_action="sold",
            server_name="백호",
        )

        combat_events = parser.parse(wrap_reassembled(combat_raw))
        self.assertEqual(len(combat_events), 1)
        combat = combat_events[0]
        self.assertIsInstance(combat, CombatEvent)
        assert isinstance(combat, CombatEvent)
        self.assertEqual(combat.damage, 52000)
        self.assertEqual(combat.exp_gained, 150000)
        self.assertEqual(combat.gold_gained, 42000)
        self.assertTrue(combat.is_critical)
        self.assertEqual(combat.skill_name, "천벌화시")
        self.assertEqual(combat.to_dict()["event_type"], "combat")

        drop_events = parser.parse(wrap_reassembled(drop_raw))
        self.assertEqual(len(drop_events), 1)
        drop = drop_events[0]
        self.assertIsInstance(drop, DropEvent)
        assert isinstance(drop, DropEvent)
        self.assertEqual(drop.item_id, 50012)
        self.assertEqual(drop.item_name, "봉인의돌")
        self.assertEqual(drop.total_value, 37_000_000)
        self.assertEqual(drop.rarity, "epic")

        market_events = parser.parse(wrap_reassembled(market_raw))
        self.assertEqual(len(market_events), 1)
        market = market_events[0]
        self.assertIsInstance(market, MarketEvent)
        assert isinstance(market, MarketEvent)
        self.assertEqual(market.unit_price, 19_000_000)
        self.assertEqual(market.total_price, 57_000_000)
        self.assertEqual(market.market_action, "sold")
        self.assertEqual(market.server_name, "백호")

    def test_unknown_opcode_and_malformed_resilience(self) -> None:
        parser = MockParser()
        unknown_raw = MockPacketBuilder.build_unknown_packet(opcode=0x8888, body=b"\xAA\xBB\xCC")

        # Suppressed when emit_unknown=False
        self.assertEqual(parser.parse(wrap_reassembled(unknown_raw), emit_unknown=False), [])

        # Emitted when emit_unknown=True
        events = parser.parse(wrap_reassembled(unknown_raw), emit_unknown=True)
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0], UnknownPacketEvent)
        assert isinstance(events[0], UnknownPacketEvent)
        self.assertEqual(events[0].opcode, 0x8888)
        self.assertEqual(events[0].payload_preview, b"\xAA\xBB\xCC")

        # Truncated combat body must not crash, only increment parse_errors
        truncated = MockPacketBuilder.wrap_frame(MockOpcode.COMBAT_HIT, b"\x01\x02")
        self.assertEqual(parser.parse(wrap_reassembled(truncated)), [])
        self.assertEqual(parser.stats.parse_errors, 1)

        # Too short header (< 4 bytes)
        self.assertEqual(parser.parse(wrap_reassembled(b"\x01\x02")), [])
        self.assertEqual(parser.stats.parse_errors, 2)

    def test_opcode_override_after_protocol_update(self) -> None:
        patched_opcode = 0x0555
        parser = MockParser(opcode_overrides={"item_drop": patched_opcode})
        drop_raw = MockPacketBuilder.build_drop_packet(
            item_id=777,
            item_name="태황갑옷",
            quantity=1,
            unit_value=500_000_000,
            rarity="legendary",
            opcode=patched_opcode,
        )
        events = parser.parse(wrap_reassembled(drop_raw))
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0], DropEvent)
        assert isinstance(events[0], DropEvent)
        self.assertEqual(events[0].item_name, "태황갑옷")


class TestStreamParserWorkerPipeline(unittest.TestCase):
    def test_multithreaded_capture_queue_to_events_with_fragmentation_and_ooo(self) -> None:
        parser = default_parser_registry.create("mock")
        reassembler = TcpStreamReassembler(
            framer=parser.preferred_framer(),
            server_ip="203.0.113.10",
            server_port=10000,
        )
        in_queue: queue.Queue[CapturedPacket] = queue.Queue()
        out_queue: queue.Queue[PacketEvent] = queue.Queue()
        callback_events: list[PacketEvent] = []

        worker = StreamParserWorker(
            input_queue=in_queue,
            reassembler=reassembler,
            parser=parser,
            on_event=callback_events.append,
            event_queue=out_queue,
            emit_unknown=True,
        )
        worker.start()

        try:
            frames = MockPacketBuilder.build_sample_session_frames()
            frames.append(MockPacketBuilder.build_unknown_packet(opcode=0xBEEF))
            raw_stream = b"".join(frames)

            # Build TCP segments sliced across frame boundaries
            segments: list[tuple[int, bytes]] = []
            seq = 5001
            step = 17
            for pos in range(0, len(raw_stream), step):
                chunk = raw_stream[pos : pos + step]
                segments.append((seq, chunk))
                seq += len(chunk)

            # Swap two adjacent segments to exercise out-of-order reassembly
            segments[1], segments[2] = segments[2], segments[1]

            in_queue.put(
                CapturedPacket(
                    timestamp=10.0,
                    protocol="TCP",
                    src_ip="203.0.113.10",
                    src_port=10000,
                    dst_ip="192.168.0.5",
                    dst_port=54321,
                    payload=b"",
                    tcp_seq=5000,
                    tcp_flags=TCP_SYN,
                )
            )
            for idx, (seg_seq, payload) in enumerate(segments):
                in_queue.put(
                    CapturedPacket(
                        timestamp=10.0 + idx * 0.01,
                        protocol="TCP",
                        src_ip="203.0.113.10",
                        src_port=10000,
                        dst_ip="192.168.0.5",
                        dst_port=54321,
                        payload=payload,
                        tcp_seq=seg_seq,
                        tcp_flags=TCP_PSH | TCP_ACK,
                    )
                )
            in_queue.put(
                CapturedPacket(
                    timestamp=20.0,
                    protocol="TCP",
                    src_ip="203.0.113.10",
                    src_port=10000,
                    dst_ip="192.168.0.5",
                    dst_port=54321,
                    payload=b"",
                    tcp_seq=seq,
                    tcp_flags=TCP_FIN | TCP_ACK,
                )
            )

            in_queue.join()
        finally:
            worker.stop()

        self.assertEqual(len(callback_events), 7)
        self.assertEqual(out_queue.qsize(), 7)
        self.assertEqual(
            [e.event_type for e in callback_events],
            ["combat", "drop", "combat", "drop", "market", "market", "unknown"],
        )
        self.assertEqual(parser.stats.parse_errors, 0)
        self.assertEqual(reassembler.stats.out_of_order_segments, 1)
        self.assertEqual(reassembler.active_stream_count, 0)


if __name__ == "__main__":
    unittest.main()
