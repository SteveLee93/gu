"""Gersang Packet Utility - Main Entrypoint (GUI Overlay & CLI Modes).

Default behavior (no arguments or `--gui`):
    Launches the PyQt6 translucent overlay application.

CLI examples:
    .venv\\Scripts\\python.exe main.py --check-env
    .venv\\Scripts\\python.exe main.py --list-interfaces
    .venv\\Scripts\\python.exe main.py --list-processes
    .venv\\Scripts\\python.exe main.py --demo-mock
    .venv\\Scripts\\python.exe main.py --cli --process Gersang.exe --hex
    .venv\\Scripts\\python.exe main.py --cli --replay sample.pcap --hex
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import queue
import sys
import time
from pathlib import Path

from core.analyzer import (
    analyze_records,
    load_records_from_pcap,
    load_records_jsonl,
)
from core.capture import (
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_SYN,
    CaptureConfig,
    CaptureError,
    CapturedPacket,
    PacketCaptureEngine,
    PcapReplayer,
    check_npcap_installed,
    list_interfaces,
)
from core.config import DEFAULT_CONFIG_PATH, load_app_config
from core.events import PacketEvent
from core.parser import (
    BaseParser,
    MockPacketBuilder,
    StreamParserWorker,
    default_parser_registry,
)
from core.process_detector import list_network_processes, suggest_target_endpoint
from core.reassembler import (
    FrameExtractor,
    LengthPrefixedFramer,
    PassthroughFramer,
    TcpStreamReassembler,
)


def is_admin() -> bool:
    """Return True if the current process runs with administrator/root privileges."""
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def require_admin_or_exit(*, allow_non_admin: bool = False) -> None:
    """Verify administrator privileges on Windows before starting live packet capture."""
    if is_admin():
        return

    if allow_non_admin:
        logging.warning("관리자 권한이 아니지만 --allow-non-admin 옵션으로 계속 진행합니다.")
        return

    print(
        "[오류] 실시간 패킷 캡처에는 관리자 권한이 필요합니다.\n"
        "       Windows PowerShell 또는 터미널을 '관리자 권한으로 실행'한 뒤 다시 시도해 주세요.\n"
        "       (GUI 실행은 `run_overlay_admin.bat` 또는 오프라인 리플레이 `--replay <파일.pcap>`을 사용하세요.)",
        file=sys.stderr,
    )
    sys.exit(1)


def build_framer(
    mode: str,
    header_size: int = 2,
    byteorder: str = "little",
    includes_header: bool = True,
    max_frame_size: int = 65536,
) -> FrameExtractor:
    if mode == "length":
        order = "big" if byteorder == "big" else "little"
        return LengthPrefixedFramer(
            header_size=header_size,
            byteorder=order,
            includes_header=includes_header,
            max_frame_size=max_frame_size,
        )
    return PassthroughFramer()


def print_interfaces() -> int:
    if sys.platform == "win32" and not check_npcap_installed():
        print(
            "[경고] Npcap이 감지되지 않았습니다. "
            "Npcap(WinPcap API 호환 모드)을 먼저 설치해 주세요.",
            file=sys.stderr,
        )
    try:
        ifaces = list_interfaces()
    except CaptureError as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 1

    if not ifaces:
        print("탐지된 네트워크 인터페이스가 없습니다.")
        return 0

    print(f"탐지된 네트워크 인터페이스 ({len(ifaces)}개):")
    for idx, iface in enumerate(ifaces, start=1):
        print(f"  [{idx}] {iface.display_label()}")
        print(f"      name={iface.name} | mac={iface.mac or '-'}")
    return 0


def print_processes(filter_query: str = "") -> int:
    try:
        conns = list_network_processes(include_loopback=False)
    except Exception as exc:
        print(f"[오류] 프로세스 네트워크 목록 조회 실패: {exc}", file=sys.stderr)
        return 1

    q = filter_query.strip().lower()
    if q:
        conns = [c for c in conns if q in c.process_name.lower() or q in c.remote_ip]

    if not conns:
        print("일치하는 활성 네트워크 프로세스가 없습니다.")
        return 0

    print(f"활성 네트워크 프로세스 ({len(conns)}건):")
    for idx, conn in enumerate(conns[:50], start=1):
        print(f"  [{idx:02d}] {conn.display_label()}")
    return 0


def run_mock_demo() -> int:
    """Run an offline end-to-end CLI demo feeding dummy TCP segments through the full pipeline."""
    parser = default_parser_registry.create("mock")
    reassembler = TcpStreamReassembler(
        framer=parser.preferred_framer(),
        server_ip="203.0.113.10",
        server_port=10000,
    )
    packet_queue: queue.Queue[CapturedPacket] = queue.Queue()
    events_collected: list[PacketEvent] = []

    def handle_event(event: PacketEvent) -> None:
        events_collected.append(event)
        print(f"  -> {event.summary()}")

    worker = StreamParserWorker(
        input_queue=packet_queue,
        reassembler=reassembler,
        parser=parser,
        on_event=handle_event,
        emit_unknown=True,
    )

    print("[Mock 데모 시작] 더미 패킷을 분할/병합된 TCP 세그먼트로 주입합니다...")
    worker.start()

    try:
        sample_frames = MockPacketBuilder.build_sample_session_frames()
        sample_frames.append(MockPacketBuilder.build_unknown_packet(opcode=0x7777))
        stream_bytes = b"".join(sample_frames)

        seq = 1000
        now = time.time()
        packet_queue.put(
            CapturedPacket(
                timestamp=now,
                protocol="TCP",
                src_ip="203.0.113.10",
                src_port=10000,
                dst_ip="192.168.0.5",
                dst_port=54321,
                payload=b"",
                tcp_seq=seq,
                tcp_flags=TCP_SYN,
            )
        )
        seq += 1

        chunk_size = 19
        for idx in range(0, len(stream_bytes), chunk_size):
            chunk = stream_bytes[idx : idx + chunk_size]
            packet_queue.put(
                CapturedPacket(
                    timestamp=now + idx * 0.001,
                    protocol="TCP",
                    src_ip="203.0.113.10",
                    src_port=10000,
                    dst_ip="192.168.0.5",
                    dst_port=54321,
                    payload=chunk,
                    tcp_seq=seq,
                    tcp_flags=TCP_PSH | TCP_ACK,
                )
            )
            seq += len(chunk)

        packet_queue.put(
            CapturedPacket(
                timestamp=now + 1.0,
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
        packet_queue.join()
    finally:
        worker.stop()

    print(
        f"[Mock 데모 완료] segments={reassembler.stats.segments_processed}, "
        f"frames={reassembler.stats.frames_emitted}, "
        f"events={len(events_collected)}, "
        f"unknown={parser.stats.unknown_opcodes}, "
        f"errors={parser.stats.parse_errors}"
    )
    return 0


def run_capture_or_replay(args: argparse.Namespace) -> int:
    app_cfg = load_app_config(args.config)
    cap_cfg = app_cfg.capture
    reasm_cfg = app_cfg.reassembler

    target_ip = args.ip if args.ip is not None else (cap_cfg.target_ip or None)
    target_port = args.port if args.port is not None else cap_cfg.target_port
    protocol = args.protocol or cap_cfg.protocol

    if args.process:
        detected = suggest_target_endpoint(args.process)
        if detected is None:
            print(
                f"[오류] 실행 중인 프로세스 '{args.process}'의 원격 네트워크 연결을 찾을 수 없습니다.",
                file=sys.stderr,
            )
            return 1
        print(f"[프로세스 자동 감지] {detected.display_label()}")
        target_ip = detected.remote_ip
        target_port = detected.remote_port
        protocol = detected.protocol.lower()

    config = CaptureConfig(
        interface=args.iface if args.iface is not None else (cap_cfg.interface or None),
        protocol=protocol,  # type: ignore[arg-type]
        target_ip=target_ip,
        target_port=target_port,
        bpf_filter=args.bpf if args.bpf is not None else (cap_cfg.bpf_filter or None),
        queue_maxsize=cap_cfg.queue_maxsize,
        record_pcap_path=args.record if args.record is not None else (cap_cfg.record_pcap_path or None),
    )

    parser: BaseParser | None = None
    parser_name = args.parser or (cap_cfg.parser if cap_cfg.parser != "none" else None)
    if parser_name:
        try:
            parser = default_parser_registry.create(parser_name)
        except KeyError as exc:
            print(f"[오류] {exc}", file=sys.stderr)
            return 1

    if args.framer:
        framer_mode = args.framer
        framer = build_framer(
            mode=framer_mode,
            header_size=reasm_cfg.length_header_size,
            byteorder=reasm_cfg.length_byteorder,
            includes_header=reasm_cfg.length_includes_header,
            max_frame_size=reasm_cfg.max_frame_size,
        )
    elif parser is not None:
        framer = parser.preferred_framer()
        framer_mode = type(framer).__name__
    else:
        framer_mode = reasm_cfg.mode
        framer = build_framer(
            mode=framer_mode,
            header_size=reasm_cfg.length_header_size,
            byteorder=reasm_cfg.length_byteorder,
            includes_header=reasm_cfg.length_includes_header,
            max_frame_size=reasm_cfg.max_frame_size,
        )

    reassembler = TcpStreamReassembler(
        framer=framer,
        server_ip=config.target_ip,
        server_port=config.target_port,
        stream_timeout_sec=reasm_cfg.stream_timeout_sec,
    )

    packet_queue: queue.Queue[CapturedPacket] = queue.Queue(maxsize=config.queue_maxsize)

    if args.replay:
        source: PacketCaptureEngine | PcapReplayer = PcapReplayer(
            pcap_path=args.replay,
            config=config,
            output_queue=packet_queue,
            speed=args.speed,
        )
        print(f"[리플레이 시작] 파일: {args.replay} (speed={args.speed}x, framer={framer_mode})")
    else:
        require_admin_or_exit(allow_non_admin=args.allow_non_admin)
        source = PacketCaptureEngine(config=config, output_queue=packet_queue)
        print(
            f"[실시간 캡처 시작] iface={config.interface or 'default'}, "
            f"proto={config.protocol}, ip={config.target_ip or '*'}, "
            f"port={config.target_port or '*'}, framer={framer_mode}"
        )
        if config.record_pcap_path:
            print(f"[PCAP 녹화 활성] 저장 경로: {config.record_pcap_path}")
        print("종료하려면 Ctrl+C를 누르세요.")

    try:
        source.start()
    except (CaptureError, FileNotFoundError, ValueError) as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 1

    last_cleanup = time.time()
    frame_limit = args.max_frames
    emitted = 0

    try:
        while True:
            try:
                pkt = packet_queue.get(timeout=0.2)
            except queue.Empty:
                if isinstance(source, PcapReplayer) and not source.is_running:
                    break
                now = time.time()
                if now - last_cleanup >= 30.0:
                    reassembler.cleanup_stale_streams(now)
                    last_cleanup = now
                continue

            frames = reassembler.feed(pkt)
            for frame in frames:
                emitted += 1
                print(f"#{emitted:04d} {frame.summary()}")
                if parser is not None:
                    for event in parser.parse(frame, emit_unknown=args.show_unknown):
                        print(f"       {event.summary()}")
                if args.hex:
                    print(frame.format_hex_dump(max_bytes=args.hex_bytes))
                if frame_limit and emitted >= frame_limit:
                    raise KeyboardInterrupt
    except KeyboardInterrupt:
        print("\n[중지 요청] 캡처 엔진을 안전하게 종료합니다...")
    finally:
        source.stop()

    print(
        f"[통계] captured={source.stats.packets_captured}, "
        f"enqueued={source.stats.packets_enqueued}, "
        f"dropped={source.stats.packets_dropped_queue_full}, "
        f"frames={reassembler.stats.frames_emitted}, "
        f"retrans={reassembler.stats.retransmitted_segments}, "
        f"ooo={reassembler.stats.out_of_order_segments}"
    )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Gersang Packet Utility (Passive Packet Monitor & Overlay)",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="PyQt6 투명 오버레이 GUI 모드로 실행 (기본 모드)",
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="콘솔(CLI) 모드로 실시간 패킷 캡처/리플레이 실행",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="설정 JSON 파일 경로 (기본값: config.json)",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="사용 가능한 네트워크 인터페이스 목록 출력",
    )
    parser.add_argument(
        "--list-processes",
        nargs="?",
        const="",
        default=None,
        help="활성 네트워크 연결을 가진 실행 중 프로세스 목록 출력 (선택: 검색어)",
    )
    parser.add_argument(
        "--check-env",
        action="store_true",
        help="관리자 권한 및 Npcap 설치 상태 점검",
    )
    parser.add_argument(
        "--analyze",
        type=Path,
        default=None,
        help="저장된 .jsonl 덤프 또는 .pcap 파일의 프로토콜 구조/엔트로피/Opcode 후보를 자동 분석",
    )
    parser.add_argument(
        "--demo-mock",
        action="store_true",
        help="더미 패킷 재조립 -> MockParser 파이프라인 CLI 시연",
    )
    parser.add_argument("--process", type=str, default=None, help="대상 프로세스 이름 자동 감지 (예: Gersang.exe)")
    parser.add_argument("--parser", type=str, default=None, help="적용할 파서 플러그인 이름 (예: mock)")
    parser.add_argument("--show-unknown", action="store_true", help="미확인 Opcode 이벤트도 출력")
    parser.add_argument("--iface", type=str, default=None, help="캡처할 네트워크 인터페이스 이름")
    parser.add_argument("--protocol", choices=("tcp", "udp", "both"), default=None, help="수집할 프로토콜 필터")
    parser.add_argument("--ip", type=str, default=None, help="대상 서버 IP 주소")
    parser.add_argument("--port", type=int, default=None, help="대상 서버 포트 번호")
    parser.add_argument("--bpf", type=str, default=None, help="사용자 지정 BPF 필터 문자열")
    parser.add_argument("--record", type=str, default=None, help="수집 패킷을 저장할 .pcap 파일 경로")
    parser.add_argument("--replay", type=str, default=None, help="오프라인 리플레이할 .pcap 파일 경로")
    parser.add_argument("--speed", type=float, default=0.0, help="PCAP 리플레이 배속 (0.0=최대속도, 1.0=실시간)")
    parser.add_argument("--framer", choices=("passthrough", "length"), default=None, help="TCP 프레임 분할 방식")
    parser.add_argument("--hex", action="store_true", help="재조립된 프레임의 Hex/ASCII 덤프 출력")
    parser.add_argument("--hex-bytes", type=int, default=128, help="Hex 덤프 최대 표시 바이트 수")
    parser.add_argument("--max-frames", type=int, default=0, help="지정된 프레임 수 출력 후 자동 종료 (0=무제한)")
    parser.add_argument("--allow-non-admin", action="store_true", help="관리자 권한 체크 건너뛰기 (디버깅용)")
    parser.add_argument("--debug", action="store_true", help="디버그 로그 활성화")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.check_env:
        admin_ok = is_admin()
        npcap_ok = check_npcap_installed()
        print(f"Python 버전 : {sys.version.split()[0]}")
        print(f"관리자 권한 : {'예 (OK)' if admin_ok else '아니오 (실시간 캡처 시 관리자 실행 필요)'}")
        print(f"Npcap 감지  : {'예 (OK)' if npcap_ok else '아니오 (Npcap WinPcap 호환 모드 설치 필요)'}")
        return 0

    if args.list_interfaces:
        return print_interfaces()

    if args.list_processes is not None:
        return print_processes(args.list_processes)

    if args.analyze is not None:
        target_path: Path = args.analyze
        if not target_path.exists():
            print(f"[오류] 분석할 파일을 찾을 수 없습니다: {target_path}", file=sys.stderr)
            return 1
        if target_path.suffix.lower() in (".pcap", ".pcapng"):
            records = load_records_from_pcap(
                target_path,
                target_ip=args.ip,
                target_port=args.port,
            )
        else:
            records = load_records_jsonl(target_path)
        report = analyze_records(records)
        print(report.format_text())
        return 0

    if args.demo_mock:
        return run_mock_demo()

    # Launch CLI mode if explicitly requested or if replay/cli flags are supplied
    cli_mode = args.cli or bool(args.replay or args.process or args.ip or args.port or args.bpf or args.record)
    if cli_mode and not args.gui:
        return run_capture_or_replay(args)

    from ui.overlay import launch_overlay_app

    return launch_overlay_app(config_path=args.config)


if __name__ == "__main__":
    raise SystemExit(main())
