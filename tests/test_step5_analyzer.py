"""Protocol discovery analyzer tests: entropy, framing detection, CP949 strings, and JSONL I/O."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.analyzer import (
    CaptureRecord,
    analyze_records,
    compute_entropy,
    extract_readable_strings,
    load_records_jsonl,
    save_records_jsonl,
)
from core.parser import MockPacketBuilder


class TestProtocolAnalyzer(unittest.TestCase):
    def test_entropy_and_cp949_extraction(self) -> None:
        low_entropy = compute_entropy(b"\x00" * 64 + b"ABCD")
        high_entropy = compute_entropy(bytes(range(256)))
        self.assertLess(low_entropy, 1.5)
        self.assertGreater(high_entropy, 7.9)

        cp949_payload = b"\x00\x01" + "봉인의돌 획득".encode("cp949") + b"\x00\x00"
        strings = extract_readable_strings(cp949_payload)
        self.assertTrue(any("봉인의돌" in s for s in strings))

    def test_jsonl_roundtrip_and_structure_detection(self) -> None:
        frames = MockPacketBuilder.build_sample_session_frames()
        records: list[CaptureRecord] = []
        for idx, payload in enumerate(frames):
            records.append(
                CaptureRecord(
                    kind="frame",
                    timestamp=1000.0 + idx * 0.2,
                    direction="S2C",
                    protocol="TCP",
                    src_ip="203.0.113.10",
                    src_port=10000,
                    dst_ip="192.168.0.5",
                    dst_port=54321,
                    payload=payload,
                )
            )
        records.insert(
            2,
            CaptureRecord(kind="marker", timestamp=1000.3, label="아이템 드랍"),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            dump_path = Path(tmpdir) / "sample_dump.jsonl"
            save_records_jsonl(records, dump_path)
            loaded = load_records_jsonl(dump_path)
            self.assertEqual(len(loaded), len(records))

            report = analyze_records(loaded)
            self.assertEqual(report.frame_count, len(frames))
            self.assertEqual(report.marker_count, 1)

            # Mock packets use 2-byte LE inclusive total_length -> must score 100%
            top_framing_name, top_ratio, _ = report.framing_candidates[0]
            self.assertIn("u16 LE (헤더 포함 total_len)", top_framing_name)
            self.assertAlmostEqual(top_ratio, 1.0, places=3)

            text = report.format_text()
            self.assertIn("Gersang Packet Structure Analysis Report", text)
            self.assertIn("아이템 드랍", text)


if __name__ == "__main__":
    unittest.main()
