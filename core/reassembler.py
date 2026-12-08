"""TCP stream reassembly and application-layer packet framing module.

Reconstructs ordered byte streams per directional TCP flow (handling splits,
coalescing, out-of-order segments, and retransmissions) and extracts complete
application-level frames via a pluggable framing strategy.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Literal

from core.capture import (
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
    CapturedPacket,
    ProtocolType,
    format_hex_dump,
)

logger = logging.getLogger(__name__)

Direction = Literal["S2C", "C2S", "UNKNOWN"]
ByteOrder = Literal["little", "big"]

_UINT32_MOD = 0x100000000
_UINT32_HALF = 0x80000000


def _seq_diff(a: int, b: int) -> int:
    """Return signed 32-bit TCP sequence difference (a - b)."""
    return ((a - b + _UINT32_HALF) & 0xFFFFFFFF) - _UINT32_HALF


def _seq_add(seq: int, offset: int) -> int:
    """Advance a 32-bit TCP sequence number with wraparound."""
    return (seq + offset) & 0xFFFFFFFF


@dataclass(frozen=True, slots=True)
class StreamKey:
    """Directional 4-tuple uniquely identifying one side of a TCP/UDP flow."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    def __str__(self) -> str:
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}"


@dataclass(frozen=True, slots=True)
class ReassembledFrame:
    """A complete application-level message extracted from a stream or UDP datagram."""

    timestamp: float
    stream_key: StreamKey
    protocol: ProtocolType
    payload: bytes
    direction: Direction = "UNKNOWN"

    def summary(self) -> str:
        return (
            f"[{self.direction}] {self.protocol} {self.stream_key} "
            f"frame_len={len(self.payload)}"
        )

    def format_hex_dump(self, max_bytes: int = 256, width: int = 16) -> str:
        return format_hex_dump(self.payload, max_bytes=max_bytes, width=width)


@dataclass(slots=True)
class ReassemblerStats:
    """Diagnostic counters for TCP stream reassembly."""

    segments_processed: int = 0
    frames_emitted: int = 0
    retransmitted_segments: int = 0
    out_of_order_segments: int = 0
    streams_created: int = 0
    streams_closed: int = 0
    streams_evicted_stale: int = 0
    buffer_overflow_resets: int = 0
    framing_desync_resets: int = 0


class FrameExtractor(ABC):
    """Strategy interface for slicing application frames out of a TCP byte stream."""

    @abstractmethod
    def extract(self, buffer: bytearray) -> list[bytes]:
        """Extract all complete frames from `buffer` and delete consumed bytes in-place."""


class PassthroughFramer(FrameExtractor):
    """Emits all currently contiguous bytes immediately as a single frame.

    Ideal during initial reverse-engineering / hex dump sniffing before the
    game's exact header length format has been determined.
    """

    def extract(self, buffer: bytearray) -> list[bytes]:
        if not buffer:
            return []
        frame = bytes(buffer)
        buffer.clear()
        return [frame]


class LengthPrefixedFramer(FrameExtractor):
    """Extracts frames prefixed with a fixed-size integer length header.

    Supports both total-length headers (`includes_header=True`, where length
    includes the header bytes) and body-length headers (`includes_header=False`).
    """

    def __init__(
        self,
        header_size: int = 2,
        byteorder: ByteOrder = "little",
        includes_header: bool = True,
        length_offset: int = 0,
        max_frame_size: int = 65536,
    ) -> None:
        if header_size not in (1, 2, 4):
            raise ValueError(f"header_size must be 1, 2, or 4; got {header_size}")
        if length_offset < 0:
            raise ValueError(f"length_offset must be >= 0; got {length_offset}")
        if max_frame_size < header_size + length_offset:
            raise ValueError("max_frame_size is smaller than header size")

        self.header_size = header_size
        self.byteorder = byteorder
        self.includes_header = includes_header
        self.length_offset = length_offset
        self.max_frame_size = max_frame_size
        self.desync_count = 0

    def extract(self, buffer: bytearray) -> list[bytes]:
        frames: list[bytes] = []
        min_header_bytes = self.length_offset + self.header_size

        while len(buffer) >= min_header_bytes:
            raw_len = int.from_bytes(
                buffer[self.length_offset : min_header_bytes],
                byteorder=self.byteorder,
                signed=False,
            )
            total_len = raw_len if self.includes_header else (min_header_bytes + raw_len)

            # Guard against corrupted or mid-stream desynchronized headers
            if total_len < min_header_bytes or total_len > self.max_frame_size:
                logger.warning(
                    "Invalid frame length (%d) detected in stream; clearing %d buffered bytes",
                    total_len,
                    len(buffer),
                )
                self.desync_count += 1
                buffer.clear()
                break

            if len(buffer) < total_len:
                # Wait for remaining TCP segments
                break

            frames.append(bytes(buffer[:total_len]))
            del buffer[:total_len]

        return frames


@dataclass(slots=True)
class _TcpStreamState:
    """Internal per-flow TCP sequence tracking and reassembly buffer."""

    next_seq: int | None = None
    buffer: bytearray = field(default_factory=bytearray)
    pending_segments: dict[int, bytes] = field(default_factory=dict)
    last_seen: float = field(default_factory=time.time)
    total_bytes: int = 0


class TcpStreamReassembler:
    """Stateful TCP stream reassembler with pluggable application framing."""

    def __init__(
        self,
        framer: FrameExtractor | None = None,
        *,
        server_ip: str | None = None,
        server_port: int | None = None,
        max_buffer_size: int = 1024 * 1024,
        max_pending_segments: int = 128,
        stream_timeout_sec: float = 300.0,
    ) -> None:
        self._framer: FrameExtractor = framer or PassthroughFramer()
        self._server_ip = server_ip.strip() if server_ip else None
        self._server_port = server_port
        self._max_buffer_size = max_buffer_size
        self._max_pending_segments = max_pending_segments
        self._stream_timeout_sec = stream_timeout_sec
        self._streams: dict[StreamKey, _TcpStreamState] = {}
        self._stats = ReassemblerStats()

    @property
    def stats(self) -> ReassemblerStats:
        return self._stats

    @property
    def active_stream_count(self) -> int:
        return len(self._streams)

    def reset(self) -> None:
        """Clear all tracked streams and reset diagnostic counters."""
        self._streams.clear()
        self._stats = ReassemblerStats()

    def infer_direction(self, key: StreamKey) -> Direction:
        """Infer S2C / C2S traffic direction when server IP or port is known."""
        if self._server_ip is not None:
            if key.src_ip == self._server_ip:
                return "S2C"
            if key.dst_ip == self._server_ip:
                return "C2S"
        if self._server_port is not None:
            if key.src_port == self._server_port:
                return "S2C"
            if key.dst_port == self._server_port:
                return "C2S"
        return "UNKNOWN"

    def feed(self, packet: CapturedPacket) -> list[ReassembledFrame]:
        """Ingest one CapturedPacket and return zero or more complete ReassembledFrames."""
        self._stats.segments_processed += 1
        key = StreamKey(
            src_ip=packet.src_ip,
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_port=packet.dst_port,
        )
        direction = self.infer_direction(key)

        # UDP datagrams are already message-framed
        if packet.protocol == "UDP":
            if not packet.payload:
                return []
            self._stats.frames_emitted += 1
            return [
                ReassembledFrame(
                    timestamp=packet.timestamp,
                    stream_key=key,
                    protocol="UDP",
                    payload=packet.payload,
                    direction=direction,
                )
            ]

        return self._feed_tcp(packet, key, direction)

    def _feed_tcp(
        self,
        packet: CapturedPacket,
        key: StreamKey,
        direction: Direction,
    ) -> list[ReassembledFrame]:
        stream = self._streams.get(key)
        is_syn = bool(packet.tcp_flags & TCP_SYN)
        is_close = bool(packet.tcp_flags & (TCP_FIN | TCP_RST))

        if stream is None:
            if not is_syn and not packet.payload:
                # Ignore stray FIN/RST/ACK for an unknown flow
                return []
            stream = _TcpStreamState(last_seen=packet.timestamp)
            self._streams[key] = stream
            self._stats.streams_created += 1

        stream.last_seen = packet.timestamp

        # Handle SYN: establish initial expected sequence number (SYN consumes 1 seq)
        if is_syn and packet.tcp_seq is not None:
            stream.buffer.clear()
            stream.pending_segments.clear()
            stream.next_seq = _seq_add(packet.tcp_seq, 1)

        if packet.payload:
            if packet.tcp_seq is None:
                # Fallback when sequence metadata is unavailable
                stream.buffer.extend(packet.payload)
                stream.total_bytes += len(packet.payload)
            else:
                payload_seq = _seq_add(packet.tcp_seq, 1) if is_syn else packet.tcp_seq
                self._insert_tcp_payload(stream, payload_seq, packet.payload)

        # Extract complete frames from newly contiguous bytes
        prev_desync = getattr(self._framer, "desync_count", 0)
        raw_frames = self._framer.extract(stream.buffer)
        new_desync = getattr(self._framer, "desync_count", 0)
        if new_desync > prev_desync:
            self._stats.framing_desync_resets += new_desync - prev_desync

        # Prevent unbounded memory growth on stalled or misaligned streams
        if len(stream.buffer) > self._max_buffer_size:
            logger.warning(
                "Stream %s exceeded max buffer size (%d bytes); resetting buffer",
                key,
                self._max_buffer_size,
            )
            stream.buffer.clear()
            stream.pending_segments.clear()
            self._stats.buffer_overflow_resets += 1

        frames = [
            ReassembledFrame(
                timestamp=packet.timestamp,
                stream_key=key,
                protocol="TCP",
                payload=payload,
                direction=direction,
            )
            for payload in raw_frames
        ]
        self._stats.frames_emitted += len(frames)

        if is_close:
            self._streams.pop(key, None)
            self._stats.streams_closed += 1

        return frames

    def _insert_tcp_payload(
        self,
        stream: _TcpStreamState,
        seq: int,
        payload: bytes,
    ) -> None:
        """Insert a TCP segment payload using sequence numbers, handling overlaps and OOO."""
        if stream.next_seq is None:
            # Mid-stream attach: start tracking from the first observed payload segment
            stream.next_seq = seq

        diff = _seq_diff(seq, stream.next_seq)

        if diff == 0:
            # In-order segment
            stream.buffer.extend(payload)
            stream.total_bytes += len(payload)
            stream.next_seq = _seq_add(stream.next_seq, len(payload))
            self._drain_pending_segments(stream)
            return

        if diff < 0:
            # Retransmission or partial overlap with already-assembled bytes
            overlap = -diff
            if overlap >= len(payload):
                self._stats.retransmitted_segments += 1
                return
            new_bytes = payload[overlap:]
            stream.buffer.extend(new_bytes)
            stream.total_bytes += len(new_bytes)
            stream.next_seq = _seq_add(stream.next_seq, len(new_bytes))
            self._stats.retransmitted_segments += 1
            self._drain_pending_segments(stream)
            return

        # diff > 0: Out-of-order future segment; cache until the gap is filled
        self._stats.out_of_order_segments += 1
        existing = stream.pending_segments.get(seq)
        if existing is None or len(payload) > len(existing):
            if (
                existing is None
                and len(stream.pending_segments) >= self._max_pending_segments
            ):
                # Drop the farthest-future segment to keep memory bounded
                farthest_seq = max(
                    stream.pending_segments,
                    key=lambda s: _seq_diff(s, stream.next_seq or 0),
                )
                stream.pending_segments.pop(farthest_seq, None)
            stream.pending_segments[seq] = payload

    def _drain_pending_segments(self, stream: _TcpStreamState) -> None:
        """Merge cached out-of-order segments that are now contiguous with `next_seq`."""
        while stream.pending_segments and stream.next_seq is not None:
            ordered_seqs = sorted(
                stream.pending_segments,
                key=lambda s: _seq_diff(s, stream.next_seq or 0),
            )
            progressed = False
            for seg_seq in ordered_seqs:
                diff = _seq_diff(seg_seq, stream.next_seq)
                if diff > 0:
                    break
                seg_data = stream.pending_segments.pop(seg_seq)
                overlap = -diff
                if overlap < len(seg_data):
                    new_bytes = seg_data[overlap:]
                    stream.buffer.extend(new_bytes)
                    stream.total_bytes += len(new_bytes)
                    stream.next_seq = _seq_add(stream.next_seq, len(new_bytes))
                progressed = True
            if not progressed:
                break

    def cleanup_stale_streams(self, now: float | None = None) -> int:
        """Evict streams that have been idle longer than `stream_timeout_sec`."""
        current = time.time() if now is None else now
        stale_keys = [
            key
            for key, state in self._streams.items()
            if (current - state.last_seen) > self._stream_timeout_sec
        ]
        for key in stale_keys:
            self._streams.pop(key, None)
        self._stats.streams_evicted_stale += len(stale_keys)
        return len(stale_keys)
