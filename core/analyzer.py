"""Passive protocol discovery and packet structure analyzer.

Analyzes captured `.jsonl` frame dumps or `.pcap` files to identify:
- Dominant network flows (IP:port)
- Shannon entropy (plaintext vs compressed vs encrypted heuristic)
- Length-prefixed TCP framing candidates (2B/4B, LE/BE, inclusive/exclusive)
- Candidate opcode frequencies by direction (S2C / C2S)
- Embedded Korean strings (CP949/EUC-KR and UTF-8)
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from core.capture import CaptureConfig, PcapReplayer
from core.reassembler import Direction, PassthroughFramer, ReassembledFrame, StreamKey, TcpStreamReassembler

_HANGUL_OR_ASCII_RE = re.compile(r"[가-힣A-Za-z0-9_\[\]\(\)\-\s]{3,}")


@dataclass(frozen=True, slots=True)
class CaptureRecord:
    """Serializable representation of either a captured frame or a user action marker."""

    kind: str  # "frame" | "marker"
    timestamp: float
    direction: Direction = "UNKNOWN"
    protocol: str = "TCP"
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    payload: bytes = b""
    label: str = ""

    def to_json_line(self) -> str:
        data: dict[str, Any] = {
            "kind": self.kind,
            "timestamp": self.timestamp,
        }
        if self.kind == "marker":
            data["label"] = self.label
        else:
            data.update(
                {
                    "direction": self.direction,
                    "protocol": self.protocol,
                    "src_ip": self.src_ip,
                    "src_port": self.src_port,
                    "dst_ip": self.dst_ip,
                    "dst_port": self.dst_port,
                    "length": len(self.payload),
                    "hex": self.payload.hex(),
                }
            )
        return json.dumps(data, ensure_ascii=False)

    @classmethod
    def from_frame(cls, frame: ReassembledFrame) -> CaptureRecord:
        return cls(
            kind="frame",
            timestamp=frame.timestamp,
            direction=frame.direction,
            protocol=frame.protocol,
            src_ip=frame.stream_key.src_ip,
            src_port=frame.stream_key.src_port,
            dst_ip=frame.stream_key.dst_ip,
            dst_port=frame.stream_key.dst_port,
            payload=frame.payload,
        )

    @classmethod
    def from_json_dict(cls, data: dict[str, Any]) -> CaptureRecord:
        kind = str(data.get("kind") or "frame")
        ts = float(data.get("timestamp", 0.0))
        if kind == "marker":
            return cls(kind="marker", timestamp=ts, label=str(data.get("label") or ""))
        return cls(
            kind="frame",
            timestamp=ts,
            direction=data.get("direction", "UNKNOWN"),
            protocol=str(data.get("protocol") or "TCP"),
            src_ip=str(data.get("src_ip") or ""),
            src_port=int(data.get("src_port") or 0),
            dst_ip=str(data.get("dst_ip") or ""),
            dst_port=int(data.get("dst_port") or 0),
            payload=bytes.fromhex(str(data.get("hex") or "")),
        )


def compute_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 = constant, ~8.0 = encrypted/compressed)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def classify_entropy(avg_entropy: float) -> str:
    """Classify average packet payload entropy into a reverse-engineering hint."""
    if avg_entropy < 4.8:
        return "평문/구조화 바이너리 가능성 높음 (파싱 용이)"
    if avg_entropy < 6.8:
        return "혼합 바이너리 / 경량 인코딩(XOR 등) 또는 부분 압축 가능성"
    if avg_entropy < 7.5:
        return "압축(zlib/LZ) 또는 암호화 가능성 높음"
    return "고엔트로피 (강한 암호화/TLS/압축 스트림 가능성 매우 높음)"


def extract_readable_strings(
    data: bytes,
    *,
    max_strings: int = 8,
    min_len: int = 3,
) -> list[str]:
    """Extract plausible Korean (CP949 / UTF-8) and ASCII strings from raw packet bytes."""
    found: list[str] = []
    seen: set[str] = set()

    for encoding in ("cp949", "utf-8"):
        try:
            decoded = data.decode(encoding, errors="ignore")
        except Exception:
            continue
        for match in _HANGUL_OR_ASCII_RE.finditer(decoded):
            text = match.group(0).strip()
            if len(text) < min_len:
                continue
            # Prefer tokens containing Korean Hangul or meaningful alphanumerics
            has_hangul = any("\uac00" <= ch <= "\ud7a3" for ch in text)
            if not has_hangul and len(text) < 4:
                continue
            if text not in seen:
                seen.add(text)
                found.append(f"[{encoding.upper()}] {text}")
                if len(found) >= max_strings:
                    return found
    return found


def save_records_jsonl(records: Sequence[CaptureRecord], output_path: str | Path) -> Path:
    """Write captured frames and markers as newline-delimited JSON."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fp:
        for rec in records:
            fp.write(rec.to_json_line() + "\n")
    return path


def load_records_jsonl(input_path: str | Path) -> list[CaptureRecord]:
    """Load captured frames and markers from a `.jsonl` dump file."""
    path = Path(input_path)
    records: list[CaptureRecord] = []
    with path.open("r", encoding="utf-8") as fp:
        for line in fp:
            stripped = line.strip()
            if not stripped:
                continue
            records.append(CaptureRecord.from_json_dict(json.loads(stripped)))
    return records


def load_records_from_pcap(
    pcap_path: str | Path,
    *,
    target_ip: str | None = None,
    target_port: int | None = None,
) -> list[CaptureRecord]:
    """Read a `.pcap`/`.pcapng` file into CaptureRecords via PassthroughFramer."""
    cfg = CaptureConfig(protocol="both", target_ip=target_ip, target_port=target_port)
    replayer = PcapReplayer(pcap_path, config=cfg, speed=0.0)
    reasm = TcpStreamReassembler(
        framer=PassthroughFramer(),
        server_ip=target_ip,
        server_port=target_port,
    )
    records: list[CaptureRecord] = []
    for pkt in replayer.iter_packets():
        for frame in reasm.feed(pkt):
            records.append(CaptureRecord.from_frame(frame))
    return records


@dataclass(slots=True)
class AnalysisReport:
    """Structured summary produced by `analyze_records`."""

    frame_count: int = 0
    marker_count: int = 0
    total_bytes: int = 0
    avg_entropy: float = 0.0
    entropy_verdict: str = ""
    top_flows: list[tuple[str, int, int]] = field(default_factory=list)
    framing_candidates: list[tuple[str, float, int]] = field(default_factory=list)
    opcode_candidates_offset0: list[tuple[str, int, int]] = field(default_factory=list)
    opcode_candidates_offset2: list[tuple[str, int, int]] = field(default_factory=list)
    sample_strings: list[str] = field(default_factory=list)
    marker_notes: list[str] = field(default_factory=list)

    def format_text(self) -> str:
        lines = [
            "=== Gersang Packet Structure Analysis Report ===",
            f"분석 프레임 수 : {self.frame_count:,} (총 {self.total_bytes:,} bytes, 마커 {self.marker_count}개)",
            f"평균 엔트로피  : {self.avg_entropy:.2f} bits/byte -> {self.entropy_verdict}",
            "",
            "[1] 주요 네트워크 플로우 (상위 8개)",
        ]
        if self.top_flows:
            for flow, count, total_b in self.top_flows:
                lines.append(f"  - {flow} : {count:,} packets ({total_b:,} B)")
        else:
            lines.append("  (없음)")

        lines.append("")
        lines.append("[2] 길이 헤더(Framing) 후보 일치율")
        for name, ratio, matched in self.framing_candidates:
            lines.append(f"  - {name:<28} : {ratio * 100:5.1f}% ({matched:,}/{self.frame_count:,})")

        lines.append("")
        lines.append("[3] 상위 헤더/Opcode 후보 (Offset 0..1, 2바이트 LE)")
        for label, count, avg_len in self.opcode_candidates_offset0:
            lines.append(f"  - {label:<18} : {count:4d}회 (평균 {avg_len} B)")

        lines.append("")
        lines.append("[4] 상위 헤더/Opcode 후보 (Offset 2..3, 2바이트 LE - 2B 길이 헤더 뒤)")
        for label, count, avg_len in self.opcode_candidates_offset2:
            lines.append(f"  - {label:<18} : {count:4d}회 (평균 {avg_len} B)")

        if self.sample_strings:
            lines.append("")
            lines.append("[5] 탐지된 한글/문자열 샘플 (CP949 / UTF-8)")
            for text in self.sample_strings:
                lines.append(f"  - {text}")

        if self.marker_notes:
            lines.append("")
            lines.append("[6] 사용자 마커 주변 패킷 요약")
            for note in self.marker_notes:
                lines.append(f"  - {note}")

        return "\n".join(lines)


def analyze_records(records: Iterable[CaptureRecord]) -> AnalysisReport:
    """Analyze a sequence of CaptureRecords to diagnose framing, encryption, and opcodes."""
    all_records = list(records)
    frames = [r for r in all_records if r.kind == "frame" and r.payload]
    markers = [r for r in all_records if r.kind == "marker"]

    report = AnalysisReport(
        frame_count=len(frames),
        marker_count=len(markers),
    )
    if not frames:
        report.entropy_verdict = "분석할 페이로드가 없습니다."
        return report

    entropies: list[float] = []
    flow_counts: Counter[str] = Counter()
    flow_bytes: Counter[str] = Counter()

    # Framing match counters
    framing_checks: dict[str, int] = {
        "u16 LE (헤더 포함 total_len)": 0,
        "u16 LE (헤더 제외 body_len)": 0,
        "u16 BE (헤더 포함 total_len)": 0,
        "u16 BE (헤더 제외 body_len)": 0,
        "u32 LE (헤더 포함 total_len)": 0,
        "u32 LE (헤더 제외 body_len)": 0,
    }

    op0_counts: Counter[str] = Counter()
    op0_lens: defaultdict[str, list[int]] = defaultdict(list)
    op2_counts: Counter[str] = Counter()
    op2_lens: defaultdict[str, list[int]] = defaultdict(list)

    strings_seen: set[str] = set()
    sample_strings: list[str] = []

    for rec in frames:
        payload = rec.payload
        plen = len(payload)
        report.total_bytes += plen

        if plen >= 16:
            entropies.append(compute_entropy(payload))

        flow_key = f"{rec.protocol} {rec.src_ip}:{rec.src_port} -> {rec.dst_ip}:{rec.dst_port}"
        flow_counts[flow_key] += 1
        flow_bytes[flow_key] += plen

        if plen >= 2:
            u16_le = int.from_bytes(payload[0:2], "little")
            u16_be = int.from_bytes(payload[0:2], "big")
            if u16_le == plen:
                framing_checks["u16 LE (헤더 포함 total_len)"] += 1
            if u16_le + 2 == plen:
                framing_checks["u16 LE (헤더 제외 body_len)"] += 1
            if u16_be == plen:
                framing_checks["u16 BE (헤더 포함 total_len)"] += 1
            if u16_be + 2 == plen:
                framing_checks["u16 BE (헤더 제외 body_len)"] += 1

            op0_key = f"{rec.direction} 0x{u16_le:04X}"
            op0_counts[op0_key] += 1
            op0_lens[op0_key].append(plen)

        if plen >= 4:
            u32_le = int.from_bytes(payload[0:4], "little")
            if u32_le == plen:
                framing_checks["u32 LE (헤더 포함 total_len)"] += 1
            if u32_le + 4 == plen:
                framing_checks["u32 LE (헤더 제외 body_len)"] += 1

            op2 = int.from_bytes(payload[2:4], "little")
            op2_key = f"{rec.direction} 0x{op2:04X}"
            op2_counts[op2_key] += 1
            op2_lens[op2_key].append(plen)

        if len(sample_strings) < 12:
            for s in extract_readable_strings(payload, max_strings=3):
                if s not in strings_seen:
                    strings_seen.add(s)
                    sample_strings.append(s)
                    if len(sample_strings) >= 12:
                        break

    if entropies:
        report.avg_entropy = sum(entropies) / len(entropies)
    else:
        report.avg_entropy = compute_entropy(b"".join(r.payload for r in frames))
    report.entropy_verdict = classify_entropy(report.avg_entropy)

    report.top_flows = [
        (flow, cnt, flow_bytes[flow])
        for flow, cnt in flow_counts.most_common(8)
    ]

    report.framing_candidates = sorted(
        [(name, cnt / len(frames), cnt) for name, cnt in framing_checks.items()],
        key=lambda item: item[2],
        reverse=True,
    )

    report.opcode_candidates_offset0 = [
        (key, cnt, sum(op0_lens[key]) // len(op0_lens[key]))
        for key, cnt in op0_counts.most_common(10)
    ]
    report.opcode_candidates_offset2 = [
        (key, cnt, sum(op2_lens[key]) // len(op2_lens[key]))
        for key, cnt in op2_counts.most_common(10)
    ]
    report.sample_strings = sample_strings

    # Summarize frames within ±1.5 seconds of each user action marker
    for marker in markers:
        nearby = [
            f
            for f in frames
            if abs(f.timestamp - marker.timestamp) <= 1.5
        ]
        preview_ops = [
            f"{f.direction}:0x{int.from_bytes(f.payload[2:4], 'little'):04X}({len(f.payload)}B)"
            if len(f.payload) >= 4
            else f"{f.direction}:{len(f.payload)}B"
            for f in nearby[:6]
        ]
        report.marker_notes.append(
            f"[{marker.label or 'MARKER'}] ±1.5s 내 {len(nearby)}개 패킷: {', '.join(preview_ops) or '없음'}"
        )

    return report
