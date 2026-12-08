"""Passive network packet capture engine and offline PCAP replay module.

Strictly read-only (passive): captures and replays traffic for analysis only.
No packet injection, modification, or transmission capabilities are included.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import queue
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Literal

logger = logging.getLogger(__name__)

# TCP header flag bitmasks
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

ProtocolType = Literal["TCP", "UDP"]
FilterProtocol = Literal["tcp", "udp", "both"]


class CaptureError(RuntimeError):
    """Raised when the capture engine cannot be initialized or started."""


@dataclass(frozen=True, slots=True)
class CapturedPacket:
    """Normalized representation of a single captured TCP/UDP packet."""

    timestamp: float
    protocol: ProtocolType
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    payload: bytes
    tcp_seq: int | None = None
    tcp_flags: int = 0
    raw_length: int = 0

    def format_flags(self) -> str:
        """Return human-readable TCP flags (e.g., 'SYN|ACK')."""
        if self.protocol != "TCP":
            return "-"
        names: list[str] = []
        if self.tcp_flags & TCP_SYN:
            names.append("SYN")
        if self.tcp_flags & TCP_ACK:
            names.append("ACK")
        if self.tcp_flags & TCP_PSH:
            names.append("PSH")
        if self.tcp_flags & TCP_FIN:
            names.append("FIN")
        if self.tcp_flags & TCP_RST:
            names.append("RST")
        return "|".join(names) if names else "NONE"

    def summary(self) -> str:
        """Return a single-line summary for logging and debug consoles."""
        seq_part = f" seq={self.tcp_seq}" if self.tcp_seq is not None else ""
        flags_part = f" [{self.format_flags()}]" if self.protocol == "TCP" else ""
        return (
            f"{self.protocol} {self.src_ip}:{self.src_port} -> "
            f"{self.dst_ip}:{self.dst_port}{flags_part}{seq_part} "
            f"len={len(self.payload)}"
        )

    def format_hex_dump(self, max_bytes: int = 256, width: int = 16) -> str:
        """Format payload as a side-by-side Hex + ASCII dump."""
        return format_hex_dump(self.payload, max_bytes=max_bytes, width=width)


@dataclass(frozen=True, slots=True)
class NetworkInterface:
    """Metadata for a local network adapter discovered via Npcap/Scapy."""

    name: str
    description: str
    ip: str
    mac: str
    guid: str = ""

    def display_label(self) -> str:
        ip_text = self.ip or "No IP"
        desc = self.description or self.name
        return f"{desc} ({ip_text})"


@dataclass(slots=True)
class CaptureConfig:
    """Configuration for live capture or offline PCAP replay."""

    interface: str | None = None
    protocol: FilterProtocol = "tcp"
    target_ip: str | None = None
    target_port: int | None = None
    bpf_filter: str | None = None
    queue_maxsize: int = 4096
    record_pcap_path: str | None = None
    promisc: bool = False


@dataclass(slots=True)
class CaptureStats:
    """Runtime telemetry for packet capture or replay."""

    packets_captured: int = 0
    packets_enqueued: int = 0
    packets_dropped_queue_full: int = 0
    packets_recorded: int = 0
    bytes_captured: int = 0
    started_at: float = field(default_factory=time.time)


def format_hex_dump(data: bytes, max_bytes: int = 256, width: int = 16) -> str:
    """Render bytes as a classic Wireshark-style Hex + ASCII dump."""
    if not data:
        return "<empty payload>"

    truncated = len(data) > max_bytes
    view = data[:max_bytes]
    lines: list[str] = []

    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04X}  {hex_part:<{width * 3 - 1}}  |{ascii_part}|")

    if truncated:
        lines.append(f"... ({len(data) - max_bytes} more bytes truncated)")

    return "\n".join(lines)


def check_npcap_installed() -> bool:
    """Check whether Npcap (with WinPcap API compatibility) appears installed on Windows."""
    if sys.platform != "win32":
        return True
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    npcap_dll = system_root / "System32" / "Npcap" / "wpcap.dll"
    winpcap_compat_dll = system_root / "System32" / "wpcap.dll"
    return npcap_dll.exists() or winpcap_compat_dll.exists()


def build_bpf_filter(config: CaptureConfig) -> str:
    """Build and validate a BPF filter expression from CaptureConfig."""
    if config.bpf_filter and config.bpf_filter.strip():
        return config.bpf_filter.strip()

    clauses: list[str] = []

    proto = config.protocol.lower()
    if proto == "tcp":
        clauses.append("tcp")
    elif proto == "udp":
        clauses.append("udp")
    elif proto == "both":
        clauses.append("(tcp or udp)")
    else:
        raise ValueError(f"Unsupported protocol filter: {config.protocol!r}")

    if config.target_ip and config.target_ip.strip():
        ip_str = config.target_ip.strip()
        # Validate IP syntax strictly before placing into BPF expression
        ipaddress.ip_address(ip_str)
        clauses.append(f"host {ip_str}")

    if config.target_port is not None:
        port = int(config.target_port)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port must be between 1 and 65535, got {port}")
        clauses.append(f"port {port}")

    return " and ".join(clauses)


def _matches_config_filter(pkt: CapturedPacket, config: CaptureConfig) -> bool:
    """In-memory filter matching CaptureConfig (used for offline PCAP replay)."""
    proto = config.protocol.lower()
    if proto == "tcp" and pkt.protocol != "TCP":
        return False
    if proto == "udp" and pkt.protocol != "UDP":
        return False

    if config.target_ip and config.target_ip.strip():
        target_ip = config.target_ip.strip()
        if pkt.src_ip != target_ip and pkt.dst_ip != target_ip:
            return False

    if config.target_port is not None:
        port = int(config.target_port)
        if pkt.src_port != port and pkt.dst_port != port:
            return False

    return True


def _import_scapy() -> dict[str, Any]:
    """Lazily import Scapy symbols so pure-Python logic remains testable without Scapy."""
    try:
        from scapy.all import (  # type: ignore[import-untyped]
            AsyncSniffer,
            IP,
            IPv6,
            Padding,
            PcapReader,
            PcapWriter,
            TCP,
            UDP,
            conf,
            get_working_ifaces,
        )
    except ImportError as exc:
        raise CaptureError(
            "scapy 패키지가 설치되어 있지 않습니다. "
            "`pip install -r requirements.txt`를 실행해 주세요."
        ) from exc

    return {
        "AsyncSniffer": AsyncSniffer,
        "IP": IP,
        "IPv6": IPv6,
        "Padding": Padding,
        "PcapReader": PcapReader,
        "PcapWriter": PcapWriter,
        "TCP": TCP,
        "UDP": UDP,
        "conf": conf,
        "get_working_ifaces": get_working_ifaces,
    }


def list_interfaces() -> list[NetworkInterface]:
    """Return a list of available network interfaces for packet capture."""
    scapy_mod = _import_scapy()
    get_working_ifaces = scapy_mod["get_working_ifaces"]

    interfaces: list[NetworkInterface] = []
    for iface in get_working_ifaces():
        name = str(getattr(iface, "name", "") or "")
        description = str(getattr(iface, "description", "") or name)
        ip = str(getattr(iface, "ip", "") or "")
        mac = str(getattr(iface, "mac", "") or "")
        guid = str(getattr(iface, "guid", "") or "")
        if not name and not description:
            continue
        interfaces.append(
            NetworkInterface(
                name=name,
                description=description,
                ip=ip,
                mac=mac,
                guid=guid,
            )
        )
    return interfaces


def _extract_transport_payload(transport_layer: Any, padding_cls: type) -> bytes:
    """Extract TCP/UDP payload bytes while excluding Ethernet trailer Padding."""
    payload_layer = transport_layer.payload
    if not payload_layer or isinstance(payload_layer, padding_cls):
        return b""
    raw = bytes(payload_layer)
    pad = payload_layer.getlayer(padding_cls)
    if pad is not None:
        pad_len = len(bytes(pad))
        if 0 < pad_len <= len(raw):
            raw = raw[:-pad_len]
    return raw


def scapy_packet_to_captured(pkt: Any) -> CapturedPacket | None:
    """Convert a Scapy packet into a normalized CapturedPacket (TCP/UDP only)."""
    scapy_mod = _import_scapy()
    IP = scapy_mod["IP"]
    IPv6 = scapy_mod["IPv6"]
    Padding = scapy_mod["Padding"]
    TCP = scapy_mod["TCP"]
    UDP = scapy_mod["UDP"]

    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    else:
        return None

    timestamp = float(getattr(pkt, "time", time.time()))
    raw_length = len(pkt)

    if pkt.haslayer(TCP):
        tcp_layer = pkt[TCP]
        payload = _extract_transport_payload(tcp_layer, Padding)
        flags = int(tcp_layer.flags)
        # Keep packets carrying payload or stream lifecycle flags (SYN/FIN/RST)
        if not payload and not (flags & (TCP_SYN | TCP_FIN | TCP_RST)):
            return None
        return CapturedPacket(
            timestamp=timestamp,
            protocol="TCP",
            src_ip=src_ip,
            src_port=int(tcp_layer.sport),
            dst_ip=dst_ip,
            dst_port=int(tcp_layer.dport),
            payload=payload,
            tcp_seq=int(tcp_layer.seq),
            tcp_flags=flags,
            raw_length=raw_length,
        )

    if pkt.haslayer(UDP):
        udp_layer = pkt[UDP]
        payload = _extract_transport_payload(udp_layer, Padding)
        if not payload:
            return None
        return CapturedPacket(
            timestamp=timestamp,
            protocol="UDP",
            src_ip=src_ip,
            src_port=int(udp_layer.sport),
            dst_ip=dst_ip,
            dst_port=int(udp_layer.dport),
            payload=payload,
            tcp_seq=None,
            tcp_flags=0,
            raw_length=raw_length,
        )

    return None


class PcapRecorder:
    """Thread-safe passive PCAP writer for Wireshark debugging and offline replay."""

    def __init__(self, output_path: str | Path, append: bool = False) -> None:
        self._path = Path(output_path)
        self._append = append
        self._lock = threading.Lock()
        self._writer: Any = None
        self._count = 0

    @property
    def path(self) -> Path:
        return self._path

    @property
    def packet_count(self) -> int:
        return self._count

    def open(self) -> None:
        scapy_mod = _import_scapy()
        PcapWriter = scapy_mod["PcapWriter"]
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if self._writer is None:
                self._writer = PcapWriter(
                    str(self._path),
                    append=self._append,
                    sync=True,
                )
                logger.info("PCAP recording started: %s", self._path)

    def write(self, raw_scapy_packet: Any) -> None:
        with self._lock:
            if self._writer is not None:
                self._writer.write(raw_scapy_packet)
                self._count += 1

    def close(self) -> None:
        with self._lock:
            if self._writer is not None:
                try:
                    self._writer.close()
                finally:
                    self._writer = None
                    logger.info(
                        "PCAP recording stopped (%d packets): %s",
                        self._count,
                        self._path,
                    )

    def __enter__(self) -> PcapRecorder:
        self.open()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class PacketCaptureEngine:
    """Background passive packet capture engine backed by Npcap and Scapy."""

    def __init__(
        self,
        config: CaptureConfig,
        output_queue: queue.Queue[CapturedPacket],
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        self._config = config
        self._output_queue = output_queue
        self._on_error = on_error
        self._sniffer: Any = None
        self._recorder: PcapRecorder | None = None
        self._running = False
        self._lock = threading.Lock()
        self._stats = CaptureStats()

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def stats(self) -> CaptureStats:
        return self._stats

    def start(self) -> None:
        """Start passive capture on a background thread managed by AsyncSniffer."""
        with self._lock:
            if self._running:
                return

            if sys.platform == "win32" and not check_npcap_installed():
                raise CaptureError(
                    "Npcap이 감지되지 않았습니다. Npcap을 'WinPcap API-compatible Mode' "
                    "옵션으로 설치한 뒤 관리자 권한으로 실행해 주세요."
                )

            scapy_mod = _import_scapy()
            AsyncSniffer = scapy_mod["AsyncSniffer"]
            bpf = build_bpf_filter(self._config)
            self._stats = CaptureStats(started_at=time.time())

            if self._config.record_pcap_path:
                self._recorder = PcapRecorder(self._config.record_pcap_path)
                self._recorder.open()

            sniffer_kwargs: dict[str, Any] = {
                "filter": bpf,
                "prn": self._handle_raw_packet,
                "store": False,
                "promisc": self._config.promisc,
            }
            if self._config.interface:
                sniffer_kwargs["iface"] = self._config.interface

            logger.info(
                "Starting passive capture (iface=%s, bpf=%r)",
                self._config.interface or "default",
                bpf,
            )

            try:
                self._sniffer = AsyncSniffer(**sniffer_kwargs)
                self._sniffer.start()
                self._running = True
            except Exception as exc:
                self._close_recorder()
                self._sniffer = None
                raise CaptureError(f"패킷 캡처 시작 실패: {exc}") from exc

    def stop(self, timeout: float = 3.0) -> None:
        """Stop passive capture cleanly and close any open PCAP recorder."""
        with self._lock:
            sniffer = self._sniffer
            self._sniffer = None
            self._running = False

        if sniffer is not None:
            try:
                sniffer.stop(join=True)
            except Exception as exc:
                logger.warning("Error while stopping AsyncSniffer: %s", exc)
            finally:
                thread = getattr(sniffer, "thread", None)
                if thread is not None and thread.is_alive():
                    thread.join(timeout=timeout)

        self._close_recorder()
        logger.info(
            "Passive capture stopped (captured=%d, enqueued=%d, dropped=%d)",
            self._stats.packets_captured,
            self._stats.packets_enqueued,
            self._stats.packets_dropped_queue_full,
        )

    def _close_recorder(self) -> None:
        if self._recorder is not None:
            self._recorder.close()
            self._recorder = None

    def _handle_raw_packet(self, raw_pkt: Any) -> None:
        """Scapy callback executed on the background capture thread."""
        try:
            self._stats.packets_captured += 1
            self._stats.bytes_captured += len(raw_pkt)

            if self._recorder is not None:
                self._recorder.write(raw_pkt)
                self._stats.packets_recorded += 1

            captured = scapy_packet_to_captured(raw_pkt)
            if captured is None:
                return

            try:
                self._output_queue.put_nowait(captured)
                self._stats.packets_enqueued += 1
            except queue.Full:
                self._stats.packets_dropped_queue_full += 1
        except Exception as exc:
            logger.exception("Unhandled error in packet capture callback")
            if self._on_error is not None:
                self._on_error(exc)


class PcapReplayer:
    """Offline PCAP/PCAPNG replayer feeding the exact same CapturedPacket pipeline.

    Supports both synchronous iteration (`iter_packets`) for unit tests and
    threaded background playback (`start` / `stop`) into a `queue.Queue`.
    """

    def __init__(
        self,
        pcap_path: str | Path,
        config: CaptureConfig | None = None,
        output_queue: queue.Queue[CapturedPacket] | None = None,
        speed: float = 0.0,
        on_complete: Callable[[CaptureStats], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        """Initialize the PCAP replayer.

        Args:
            pcap_path: Path to an existing `.pcap` or `.pcapng` file.
            config: Optional CaptureConfig to filter replayed packets by protocol/IP/port.
            output_queue: Target queue when running in threaded playback mode.
            speed: Playback speed multiplier. `0.0` replays as fast as possible;
                `1.0` replays in real time; `2.0` replays at 2x speed.
            on_complete: Optional callback invoked when threaded replay finishes.
            on_error: Optional callback invoked if an error occurs during replay.
        """
        if speed < 0:
            raise ValueError(f"Replay speed must be >= 0, got {speed}")
        self._path = Path(pcap_path)
        self._config = config or CaptureConfig(protocol="both")
        self._output_queue = output_queue
        self._speed = speed
        self._on_complete = on_complete
        self._on_error = on_error
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._stats = CaptureStats()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def stats(self) -> CaptureStats:
        return self._stats

    def iter_packets(self) -> Iterator[CapturedPacket]:
        """Synchronously stream matching CapturedPacket instances from the PCAP file."""
        if not self._path.exists():
            raise FileNotFoundError(f"PCAP 파일을 찾을 수 없습니다: {self._path}")

        scapy_mod = _import_scapy()
        PcapReader = scapy_mod["PcapReader"]

        self._stats = CaptureStats(started_at=time.time())
        prev_ts: float | None = None

        with PcapReader(str(self._path)) as reader:
            for raw_pkt in reader:
                if self._stop_event.is_set():
                    break

                self._stats.packets_captured += 1
                self._stats.bytes_captured += len(raw_pkt)

                captured = scapy_packet_to_captured(raw_pkt)
                if captured is None:
                    continue
                if not _matches_config_filter(captured, self._config):
                    continue

                if self._speed > 0 and prev_ts is not None:
                    delta = captured.timestamp - prev_ts
                    if delta > 0:
                        wait_time = delta / self._speed
                        if self._stop_event.wait(timeout=wait_time):
                            break
                prev_ts = captured.timestamp

                yield captured

    def start(self) -> None:
        """Start streaming PCAP packets into `output_queue` on a background thread."""
        if self._output_queue is None:
            raise ValueError("output_queue is required for threaded replay.")
        if self.is_running:
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_worker,
            name="PcapReplayerThread",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Request stop and wait for the replay thread to exit."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def join(self, timeout: float | None = None) -> None:
        """Block until the background replay finishes."""
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def _run_worker(self) -> None:
        assert self._output_queue is not None
        try:
            for captured in self.iter_packets():
                if self._stop_event.is_set():
                    break
                while not self._stop_event.is_set():
                    try:
                        self._output_queue.put(captured, timeout=0.1)
                        self._stats.packets_enqueued += 1
                        break
                    except queue.Full:
                        continue
            if self._on_complete is not None:
                self._on_complete(self._stats)
        except Exception as exc:
            logger.exception("Error during PCAP replay: %s", self._path)
            if self._on_error is not None:
                self._on_error(exc)
