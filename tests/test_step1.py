"""Step 1 verification tests: BPF filter, TCP stream reassembly, and PCAP replay."""

from __future__ import annotations

import importlib.util
import queue
import tempfile
import unittest
from pathlib import Path

from core.capture import (
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_SYN,
    CaptureConfig,
    CapturedPacket,
    PcapRecorder,
    PcapReplayer,
    build_bpf_filter,
    format_hex_dump,
)
from core.reassembler import (
    LengthPrefixedFramer,
    PassthroughFramer,
    TcpStreamReassembler,
)

HAS_SCAPY = importlib.util.find_spec("scapy") is not None


def make_length_frame(body: bytes, *, includes_header: bool = True) -> bytes:
    """Build a 2-byte little-endian length-prefixed application packet."""
    length = len(body) + 2 if includes_header else len(body)
    return length.to_bytes(2, "little") + body


def make_tcp_pkt(
    payload: bytes,
    seq: int,
    *,
    src_ip: str = "203.0.113.10",
    src_port: int = 10000,
    dst_ip: str = "192.168.0.5",
    dst_port: int = 54321,
    flags: int = TCP_PSH | TCP_ACK,
    timestamp: float = 1000.0,
) -> CapturedPacket:
    return CapturedPacket(
        timestamp=timestamp,
        protocol="TCP",
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        payload=payload,
        tcp_seq=seq,
        tcp_flags=flags,
        raw_length=len(payload) + 40,
    )


class TestBpfAndHexDump(unittest.TestCase):
    def test_build_bpf_filter_combinations(self) -> None:
        cfg = CaptureConfig(protocol="tcp", target_ip="203.0.113.10", target_port=10000)
        self.assertEqual(build_bpf_filter(cfg), "tcp and host 203.0.113.10 and port 10000")

        cfg_both = CaptureConfig(protocol="both", target_port=7777)
        self.assertEqual(build_bpf_filter(cfg_both), "(tcp or udp) and port 7777")

        cfg_override = CaptureConfig(bpf_filter="tcp port 8080")
        self.assertEqual(build_bpf_filter(cfg_override), "tcp port 8080")

    def test_build_bpf_filter_validation(self) -> None:
        with self.assertRaises(ValueError):
            build_bpf_filter(CaptureConfig(target_ip="not-an-ip"))
        with self.assertRaises(ValueError):
            build_bpf_filter(CaptureConfig(target_port=70000))

    def test_hex_dump_formatting(self) -> None:
        dump = format_hex_dump(b"\x01\x02AB", max_bytes=16, width=16)
        self.assertIn("01 02 41 42", dump)
        self.assertIn("|..AB|", dump)


class TestTcpStreamReassembler(unittest.TestCase):
    def test_fragmented_and_coalesced_frames(self) -> None:
        framer = LengthPrefixedFramer(header_size=2, byteorder="little", includes_header=True)
        reasm = TcpStreamReassembler(framer=framer, server_ip="203.0.113.10", server_port=10000)

        frame1 = make_length_frame(b"HELLO_GERSANG")
        frame2 = make_length_frame(b"DROP_ITEM_01")
        frame3 = make_length_frame(b"COMBAT_DMG_999")
        stream_bytes = frame1 + frame2 + frame3

        # SYN starts seq at 100 -> first payload byte is seq 101
        self.assertEqual(reasm.feed(make_tcp_pkt(b"", seq=100, flags=TCP_SYN)), [])

        # Split awkwardly across TCP segments (mid-header, mid-body, coalesced tail)
        chunks = [
            stream_bytes[:1],
            stream_bytes[1:7],
            stream_bytes[7:20],
            stream_bytes[20:],
        ]
        emitted = []
        seq = 101
        for chunk in chunks:
            emitted.extend(reasm.feed(make_tcp_pkt(chunk, seq=seq)))
            seq += len(chunk)

        self.assertEqual([f.payload for f in emitted], [frame1, frame2, frame3])
        self.assertTrue(all(f.direction == "S2C" for f in emitted))
        self.assertEqual(reasm.active_stream_count, 1)

        # FIN closes the tracked stream
        reasm.feed(make_tcp_pkt(b"", seq=seq, flags=TCP_FIN | TCP_ACK))
        self.assertEqual(reasm.active_stream_count, 0)

    def test_out_of_order_and_retransmission_overlap(self) -> None:
        framer = LengthPrefixedFramer(header_size=2, byteorder="little", includes_header=True)
        reasm = TcpStreamReassembler(framer=framer)

        frame = make_length_frame(b"ABCDEFGHIJ")  # 12 bytes total
        part1 = frame[:4]
        part2 = frame[4:8]
        part3 = frame[8:]

        # Part 1 arrives in order (mid-stream attach at seq 1000)
        self.assertEqual(reasm.feed(make_tcp_pkt(part1, seq=1000)), [])
        # Part 3 arrives early (out of order)
        self.assertEqual(reasm.feed(make_tcp_pkt(part3, seq=1008)), [])
        # Exact retransmission of Part 1 is ignored
        self.assertEqual(reasm.feed(make_tcp_pkt(part1, seq=1000)), [])
        # Partial overlap retransmission covering tail of part1 + all of part2
        overlap_seg = frame[2:8]
        frames = reasm.feed(make_tcp_pkt(overlap_seg, seq=1002))

        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].payload, frame)
        self.assertEqual(reasm.stats.out_of_order_segments, 1)
        self.assertEqual(reasm.stats.retransmitted_segments, 2)

    def test_sequence_number_wraparound(self) -> None:
        framer = LengthPrefixedFramer(header_size=2, byteorder="little", includes_header=True)
        reasm = TcpStreamReassembler(framer=framer)

        frame = make_length_frame(b"WRAP_AROUND_OK")
        start_seq = 0xFFFFFFFC  # Wraps past 0xFFFFFFFF after 4 bytes

        seg1 = frame[:6]
        seg2 = frame[6:]

        self.assertEqual(reasm.feed(make_tcp_pkt(seg1, seq=start_seq)), [])
        frames = reasm.feed(make_tcp_pkt(seg2, seq=(start_seq + len(seg1)) & 0xFFFFFFFF))

        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].payload, frame)

    def test_stale_stream_eviction_and_udp(self) -> None:
        reasm = TcpStreamReassembler(framer=PassthroughFramer(), stream_timeout_sec=10.0)
        frames = reasm.feed(make_tcp_pkt(b"abc", seq=1, timestamp=100.0))
        self.assertEqual(len(frames), 1)
        self.assertEqual(reasm.active_stream_count, 1)

        evicted = reasm.cleanup_stale_streams(now=115.0)
        self.assertEqual(evicted, 1)
        self.assertEqual(reasm.active_stream_count, 0)

        udp_pkt = CapturedPacket(
            timestamp=120.0,
            protocol="UDP",
            src_ip="203.0.113.10",
            src_port=10001,
            dst_ip="192.168.0.5",
            dst_port=55555,
            payload=b"\xDE\xAD\xBE\xEF",
        )
        udp_frames = reasm.feed(udp_pkt)
        self.assertEqual(len(udp_frames), 1)
        self.assertEqual(udp_frames[0].payload, b"\xDE\xAD\xBE\xEF")


@unittest.skipUnless(HAS_SCAPY, "scapy가 설치되어 있지 않아 PCAP 리플레이 테스트를 건너뜁니다.")
class TestPcapRecordAndReplay(unittest.TestCase):
    def test_pcap_record_replay_and_reassembly_pipeline(self) -> None:
        from scapy.all import IP, TCP, Ether, Raw  # type: ignore[import-untyped]

        frame1 = make_length_frame(b"PCAP_REPLAY_FRAME_1")
        frame2 = make_length_frame(b"PCAP_REPLAY_FRAME_2")
        combined = frame1 + frame2

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_file = Path(tmpdir) / "test_capture.pcap"

            # Record synthetic TCP stream split across two packets
            with PcapRecorder(pcap_file) as recorder:
                p_syn = Ether() / IP(src="203.0.113.10", dst="192.168.0.5") / TCP(
                    sport=10000, dport=54321, flags="S", seq=500
                )
                p1 = (
                    Ether()
                    / IP(src="203.0.113.10", dst="192.168.0.5")
                    / TCP(sport=10000, dport=54321, flags="PA", seq=501)
                    / Raw(load=combined[:10])
                )
                p2 = (
                    Ether()
                    / IP(src="203.0.113.10", dst="192.168.0.5")
                    / TCP(sport=10000, dport=54321, flags="PA", seq=511)
                    / Raw(load=combined[10:])
                )
                recorder.write(p_syn)
                recorder.write(p1)
                recorder.write(p2)

            # Replay via background thread + Queue into TcpStreamReassembler
            q: queue.Queue[CapturedPacket] = queue.Queue()
            cfg = CaptureConfig(protocol="tcp", target_ip="203.0.113.10", target_port=10000)
            replayer = PcapReplayer(pcap_file, config=cfg, output_queue=q, speed=0.0)
            replayer.start()
            replayer.join(timeout=5.0)

            framer = LengthPrefixedFramer(header_size=2, byteorder="little", includes_header=True)
            reasm = TcpStreamReassembler(framer=framer, server_ip="203.0.113.10", server_port=10000)

            reconstructed = []
            while not q.empty():
                reconstructed.extend(reasm.feed(q.get_nowait()))

            self.assertEqual([f.payload for f in reconstructed], [frame1, frame2])
            self.assertEqual(replayer.stats.packets_captured, 3)


if __name__ == "__main__":
    unittest.main()
