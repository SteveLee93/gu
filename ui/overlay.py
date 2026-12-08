"""PyQt6 transparent, always-on-top overlay with live packet/Hex monitor, hunting, and market tabs.

Architecture:
    Capture/Replay/Demo Thread -> queue.Queue[CapturedPacket]
        -> StreamParserWorker Thread -> Qt Signals (QueuedConnection)
        -> OverlayWindow (Main GUI Thread, non-blocking)
"""

from __future__ import annotations

import ctypes
import datetime
import logging
import os
import queue
import random
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from typing import Any

from PyQt6.QtCore import (
    QAbstractNativeEventFilter,
    QCoreApplication,
    QDate,
    QObject,
    QPoint,
    QRect,
    QSize,
    Qt,
    QTimer,
    pyqtSignal,
)
from PyQt6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPixmap, QTextCharFormat
from PyQt6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCalendarWidget,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLayout,
    QLayoutItem,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSizeGrip,
    QSizePolicy,
    QSplitter,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.analytics import SessionAnalytics
from core.analyzer import (
    CaptureRecord,
    analyze_records,
    save_records_jsonl,
)
from core.capture import (
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    CaptureConfig,
    CapturedPacket,
    PacketCaptureEngine,
    PcapReplayer,
    check_npcap_installed,
)
from core.backup import (
    BackupSummary,
    ImportMode,
    export_user_data,
    import_user_data,
    inspect_backup_archive,
)
from core.config import (
    AppConfig,
    DEFAULT_CONFIG_PATH,
    MINI_HUD_FIELD_OPTIONS,
    load_app_config,
    save_app_config,
)
from core.events import (
    BattleStateEvent,
    ChatEvent,
    DropEvent,
    FieldMapEvent,
    FieldRadarEvent,
    MarketEvent,
    PacketEvent,
    SatietyEvent,
)
from core.item_pricing import DEFAULT_PRICE_BOOK_PATH, ItemPriceBook, format_korean_unit
from core.mouse_clip import MouseClipManager
from core.playtime import OnlineTimeTracker
from core.parser import (
    BaseParser,
    MockPacketBuilder,
    StreamParserWorker,
    default_parser_registry,
)
from core.parser.gersang_parser import DEFAULT_DICT_PATH
from core.process_detector import suggest_target_endpoint
from core.reassembler import (
    LengthPrefixedFramer,
    PassthroughFramer,
    ReassembledFrame,
    TcpStreamReassembler,
)
from core.shout_alerts import DEFAULT_SHOUT_ALERTS_PATH, ShoutAlertManager
from core.village_prices import VillagePriceCatalog
from core.window_position import GameWindowPositionManager
from storage.db import DatabaseManager
from ui.field_overlay import FieldMonsterOverlayWindow, FieldOverlayCalibration
from ui.launcher_tab import LauncherTab
from ui.map_dict_dialog import MapDictDialog, load_gersang_dict
from ui.price_dialog import ItemPriceDialog
from ui.settings_dialog import SettingsDialog

logger = logging.getLogger(__name__)

# Win32 constants for global hotkeys and click-through window styles
_WM_HOTKEY = 0x0312
_HOTKEY_ID_VISIBLE = 1001
_HOTKEY_ID_CLICK_THROUGH = 1002
_HOTKEY_ID_UNLOCK_MOUSE = 1003
_HOTKEY_ID_MINI_HUD = 1004
_VK_F8 = 0x77
_VK_F9 = 0x78
_VK_F10 = 0x79
_VK_F11 = 0x7A


def _fmt_korean_compact(value: float, *, signed: bool = False) -> str:
    """Format large Korean numbers cleanly truncated to 2 decimals (e.g., 1.12억, 1.23만)."""
    return format_korean_unit(value, signed=signed)


def _clean_unit_name(raw_name: str) -> str:
    """Strip slot prefix '[01]' and level suffix '(Lv.258)' from a party unit display name."""
    cleaned = raw_name.split("]")[-1].split("(")[0].strip()
    return cleaned or raw_name.strip()
_GWL_EXSTYLE = -20
_WS_EX_LAYERED = 0x00080000
_WS_EX_TRANSPARENT = 0x00000020
_SWP_NOMOVE = 0x0002
_SWP_NOSIZE = 0x0001
_SWP_NOZORDER = 0x0004
_SWP_FRAMECHANGED = 0x0020

_MAX_PACKET_ROWS = 400


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _set_win32_click_through(hwnd: int, enabled: bool) -> None:
    """Toggle WS_EX_TRANSPARENT on Windows without recreating the QWidget window."""
    if sys.platform != "win32" or not hwnd:
        return
    try:
        user32 = ctypes.windll.user32
        get_style = getattr(user32, "GetWindowLongPtrW", user32.GetWindowLongW)
        set_style = getattr(user32, "SetWindowLongPtrW", user32.SetWindowLongW)
        get_style.argtypes = [ctypes.c_void_p, ctypes.c_int]
        get_style.restype = ctypes.c_ssize_t
        set_style.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]
        set_style.restype = ctypes.c_ssize_t

        style = get_style(hwnd, _GWL_EXSTYLE)
        if enabled:
            new_style = style | _WS_EX_LAYERED | _WS_EX_TRANSPARENT
        else:
            new_style = (style | _WS_EX_LAYERED) & ~_WS_EX_TRANSPARENT
        set_style(hwnd, _GWL_EXSTYLE, new_style)
        user32.SetWindowPos(
            ctypes.c_void_p(hwnd),
            None,
            0,
            0,
            0,
            0,
            _SWP_NOMOVE | _SWP_NOSIZE | _SWP_NOZORDER | _SWP_FRAMECHANGED,
        )
    except Exception as exc:
        logger.warning("Failed to update Win32 click-through style: %s", exc)


class _WinHotkeyFilter(QAbstractNativeEventFilter):
    """Captures Windows global WM_HOTKEY events (F8/F9/F10/F11) even while a game has focus."""

    def __init__(
        self,
        on_toggle_mini_hud: Any,
        on_toggle_visible: Any,
        on_toggle_click_through: Any,
        on_unlock_mouse: Any,
    ) -> None:
        super().__init__()
        self._on_toggle_mini_hud = on_toggle_mini_hud
        self._on_toggle_visible = on_toggle_visible
        self._on_toggle_click_through = on_toggle_click_through
        self._on_unlock_mouse = on_unlock_mouse

    def nativeEventFilter(self, event_type: Any, message: Any) -> tuple[bool, int]:
        if sys.platform == "win32" and event_type in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
            try:
                from ctypes import wintypes

                msg = wintypes.MSG.from_address(int(message))
                if msg.message == _WM_HOTKEY:
                    if msg.wParam == _HOTKEY_ID_MINI_HUD:
                        self._on_toggle_mini_hud()
                        return True, 0
                    if msg.wParam == _HOTKEY_ID_VISIBLE:
                        self._on_toggle_visible()
                        return True, 0
                    if msg.wParam == _HOTKEY_ID_CLICK_THROUGH:
                        self._on_toggle_click_through()
                        return True, 0
                    if msg.wParam == _HOTKEY_ID_UNLOCK_MOUSE:
                        self._on_unlock_mouse()
                        return True, 0
            except Exception:
                pass
        return False, 0


class _NullParser(BaseParser):
    """No-op parser used when the user only wants raw packet/Hex inspection."""

    @property
    def name(self) -> str:
        return "none"

    def extract_opcode_and_body(self, frame: ReassembledFrame) -> tuple[int, bytes]:
        return 0, frame.payload

    def parse(self, frame: ReassembledFrame, *, emit_unknown: bool = False) -> list[PacketEvent]:
        self._stats.frames_received += 1
        return []


class _MockLiveFeed:
    """Background synthetic TCP stream generator for testing the overlay UI without a game."""

    def __init__(self, output_queue: queue.Queue[CapturedPacket], interval_sec: float = 0.75) -> None:
        self._output_queue = output_queue
        self._interval = interval_sec
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="MockLiveFeed", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def _run(self) -> None:
        seq = 10000
        rng = random.Random()
        self._output_queue.put(
            CapturedPacket(
                timestamp=time.time(),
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

        monsters = ["염라대왕", "혼돈의마수", "수라왕", "화염거인"]
        skills = ["천벌화시", "허영갑주", "뇌격진", "평타"]
        drops = [
            (50012, "봉인의돌", 18_500_000, "rare"),
            (10045, "정기의구슬조각(화)", 450_000, "normal"),
            (30120, "고대신수의정수", 7_200_000, "epic"),
            (10011, "붉은색정기석", 180_000, "normal"),
        ]
        market_pool = [
            (50012, "봉인의돌", 18_500_000),
            (30120, "고대신수의정수", 7_200_000),
            (88001, "태황갑옷", 480_000_000),
        ]

        tick = 0
        while not self._stop_event.is_set():
            tick += 1
            frames: list[bytes] = []

            # Always emit a combat packet
            dmg = rng.randint(24000, 65000)
            crit = rng.random() < 0.35
            if crit:
                dmg = int(dmg * 1.45)
            frames.append(
                MockPacketBuilder.build_combat_packet(
                    damage=dmg,
                    exp_gained=rng.randint(60000, 145000),
                    gold_gained=rng.randint(15000, 48000),
                    is_critical=crit,
                    source_name="각성궁기",
                    target_name=rng.choice(monsters),
                    skill_name=rng.choice(skills),
                )
            )

            # Periodically emit a drop packet
            if tick % 2 == 0:
                item_id, name, val, rarity = rng.choice(drops)
                frames.append(
                    MockPacketBuilder.build_drop_packet(
                        item_id=item_id,
                        item_name=name,
                        quantity=rng.randint(1, 3) if rarity == "normal" else 1,
                        unit_value=val,
                        monster_name=rng.choice(monsters),
                        rarity=rarity,  # type: ignore[arg-type]
                    )
                )

            # Periodically emit a market observation
            if tick % 3 == 0:
                item_id, name, base_price = rng.choice(market_pool)
                jitter = int(base_price * rng.uniform(-0.04, 0.04))
                price = max(1000, ((base_price + jitter) // 10000) * 10000)
                frames.append(
                    MockPacketBuilder.build_market_packet(
                        item_id=item_id,
                        item_name=name,
                        unit_price=price,
                        quantity=rng.randint(1, 5),
                        seller_name=rng.choice(["한양거상", "개성상인", "부산객주"]),
                        market_action=rng.choice(["listing", "sold"]),  # type: ignore[arg-type]
                        server_name="백호",
                    )
                )

            stream_chunk = b"".join(frames)
            # Split across 2 TCP segments to exercise live reassembly
            mid = max(1, len(stream_chunk) // 2)
            for part in (stream_chunk[:mid], stream_chunk[mid:]):
                if self._stop_event.is_set():
                    break
                pkt = CapturedPacket(
                    timestamp=time.time(),
                    protocol="TCP",
                    src_ip="203.0.113.10",
                    src_port=10000,
                    dst_ip="192.168.0.5",
                    dst_port=54321,
                    payload=part,
                    tcp_seq=seq,
                    tcp_flags=TCP_PSH | TCP_ACK,
                    raw_length=len(part) + 40,
                )
                seq += len(part)
                try:
                    self._output_queue.put_nowait(pkt)
                except queue.Full:
                    pass

            self._stop_event.wait(self._interval)


class CaptureController(QObject):
    """Bridges background Capture/Reassembly/Parser threads to the Qt main thread."""

    frame_received = pyqtSignal(object)  # ReassembledFrame
    event_received = pyqtSignal(object)  # PacketEvent
    status_changed = pyqtSignal(str, str)  # (mode_key, status_text)
    error_occurred = pyqtSignal(str)

    def __init__(
        self,
        db: DatabaseManager,
        analytics: SessionAnalytics,
        price_book: ItemPriceBook,
    ) -> None:
        super().__init__()
        self._db = db
        self._analytics = analytics
        self._price_book = price_book
        self._packet_queue: queue.Queue[CapturedPacket] | None = None
        self._source: PacketCaptureEngine | PcapReplayer | _MockLiveFeed | None = None
        self._worker: StreamParserWorker | None = None
        self._reassembler: TcpStreamReassembler | None = None
        self._mode: str = "idle"

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def is_active(self) -> bool:
        return self._mode != "idle"

    @property
    def active_stream_count(self) -> int:
        return self._reassembler.active_stream_count if self._reassembler else 0

    @property
    def last_login_info(self) -> tuple[str, float] | None:
        worker = self._worker
        if worker is None:
            return None
        parser = getattr(worker, "_parser", None)
        return getattr(parser, "last_login_info", None)

    def _build_parser_and_reassembler(
        self,
        config: AppConfig,
        *,
        force_mock: bool = False,
    ) -> tuple[BaseParser, TcpStreamReassembler]:
        if force_mock:
            parser: BaseParser = default_parser_registry.create("mock")
            framer = parser.preferred_framer()
            reassembler = TcpStreamReassembler(
                framer=framer,
                server_ip="203.0.113.10",
                server_port=10000,
            )
            return parser, reassembler

        parser_name = config.capture.parser.lower()
        if parser_name and parser_name != "none":
            try:
                if parser_name == "gersang":
                    parser = default_parser_registry.create(
                        parser_name,
                        game_dir=config.game_dir,
                        market_price_lookup=self._db.get_latest_price_by_item_id,
                        price_book=self._price_book,
                    )
                else:
                    parser = default_parser_registry.create(parser_name)
            except KeyError:
                parser = _NullParser()
        else:
            parser = _NullParser()

        if config.reassembler.mode == "length":
            order = "big" if config.reassembler.length_byteorder == "big" else "little"
            framer = LengthPrefixedFramer(
                header_size=config.reassembler.length_header_size,
                byteorder=order,
                includes_header=config.reassembler.length_includes_header,
                max_frame_size=config.reassembler.max_frame_size,
            )
        else:
            framer = PassthroughFramer()

        reassembler = TcpStreamReassembler(
            framer=framer,
            server_ip=config.capture.target_ip or None,
            server_port=config.capture.target_port,
            stream_timeout_sec=config.reassembler.stream_timeout_sec,
        )
        return parser, reassembler

    def _on_worker_frame(self, frame: ReassembledFrame) -> None:
        self.frame_received.emit(frame)

    def _on_worker_event(self, event: PacketEvent) -> None:
        price_source: str | None = None
        if isinstance(event, DropEvent) and event.item_id > 0:
            _, price_source = self._price_book.resolve_price(event.item_id)
        self._analytics.ingest(event, price_source=price_source)
        try:
            self._db.save_event(event)
        except Exception as exc:
            logger.warning("SQLite save error: %s", exc)
        self.event_received.emit(event)

    def start_live_capture(self, config: AppConfig) -> bool:
        self.stop()

        cap_config = CaptureConfig(
            interface=config.capture.interface or None,
            protocol=config.capture.protocol,  # type: ignore[arg-type]
            target_ip=config.capture.target_ip or None,
            target_port=config.capture.target_port,
            bpf_filter=config.capture.bpf_filter or None,
            queue_maxsize=config.capture.queue_maxsize,
            record_pcap_path=config.capture.record_pcap_path or None,
        )

        self._packet_queue = queue.Queue(maxsize=cap_config.queue_maxsize)
        parser, reassembler = self._build_parser_and_reassembler(config)
        self._reassembler = reassembler

        worker = StreamParserWorker(
            input_queue=self._packet_queue,
            reassembler=reassembler,
            parser=parser,
            on_frame=self._on_worker_frame,
            on_event=self._on_worker_event,
            emit_unknown=(parser.name != "none"),
        )
        engine = PacketCaptureEngine(
            config=cap_config,
            output_queue=self._packet_queue,
            on_error=lambda exc: self.error_occurred.emit(str(exc)),
        )

        try:
            worker.start()
            engine.start()
        except Exception as exc:
            worker.stop()
            self._worker = None
            self._source = None
            self._mode = "idle"
            self.error_occurred.emit(str(exc))
            self.status_changed.emit("idle", "대기 중")
            return False

        self._worker = worker
        self._source = engine
        self._mode = "live"
        target_desc = (
            f"{cap_config.target_ip or '*'}:{cap_config.target_port or '*'} ({cap_config.protocol.upper()})"
        )
        self.status_changed.emit("live", f"실시간 캡처 중 · {target_desc}")
        return True

    def start_pcap_replay(self, pcap_path: str | Path, config: AppConfig, speed: float = 0.0) -> bool:
        self.stop()

        cap_config = CaptureConfig(
            protocol="both",
            target_ip=config.capture.target_ip or None,
            target_port=config.capture.target_port,
        )
        self._packet_queue = queue.Queue(maxsize=config.capture.queue_maxsize)
        parser, reassembler = self._build_parser_and_reassembler(config)
        self._reassembler = reassembler

        worker = StreamParserWorker(
            input_queue=self._packet_queue,
            reassembler=reassembler,
            parser=parser,
            on_frame=self._on_worker_frame,
            on_event=self._on_worker_event,
            emit_unknown=(parser.name != "none"),
        )

        def on_replay_done(_stats: Any) -> None:
            self.status_changed.emit("replay_done", f"PCAP 리플레이 완료 · {Path(pcap_path).name}")

        replayer = PcapReplayer(
            pcap_path=pcap_path,
            config=cap_config,
            output_queue=self._packet_queue,
            speed=speed,
            on_complete=on_replay_done,
            on_error=lambda exc: self.error_occurred.emit(str(exc)),
        )

        try:
            worker.start()
            replayer.start()
        except Exception as exc:
            worker.stop()
            self.error_occurred.emit(str(exc))
            return False

        self._worker = worker
        self._source = replayer
        self._mode = "replay"
        self.status_changed.emit("replay", f"PCAP 리플레이 · {Path(pcap_path).name}")
        return True

    def start_mock_demo(self, config: AppConfig) -> bool:
        self.stop()

        self._packet_queue = queue.Queue(maxsize=1024)
        parser, reassembler = self._build_parser_and_reassembler(config, force_mock=True)
        self._reassembler = reassembler

        worker = StreamParserWorker(
            input_queue=self._packet_queue,
            reassembler=reassembler,
            parser=parser,
            on_frame=self._on_worker_frame,
            on_event=self._on_worker_event,
            emit_unknown=True,
        )
        demo_feed = _MockLiveFeed(self._packet_queue, interval_sec=0.75)

        worker.start()
        demo_feed.start()

        self._worker = worker
        self._source = demo_feed
        self._mode = "demo"
        self.status_changed.emit("demo", "Mock 데모 스트림 실행 중")
        return True

    def stop(self) -> None:
        if self._source is not None:
            try:
                self._source.stop()
            except Exception as exc:
                logger.warning("Error stopping capture source: %s", exc)
            self._source = None

        if self._worker is not None:
            try:
                self._worker.stop()
            except Exception as exc:
                logger.warning("Error stopping parser worker: %s", exc)
            self._worker = None

        self._mode = "idle"
        self.status_changed.emit("idle", "대기 중")


class _FlowLayout(QLayout):
    """Responsive wrapping flow layout for Mini HUD metric pill chips."""

    def __init__(
        self,
        parent: QWidget | None = None,
        margin: int = 0,
        h_spacing: int = 5,
        v_spacing: int = 4,
    ) -> None:
        super().__init__(parent)
        self._items: list[QLayoutItem] = []
        self._h_space = h_spacing
        self._v_space = v_spacing
        self.setContentsMargins(margin, margin, margin, margin)

    def __del__(self) -> None:
        while self._items:
            self.takeAt(0)

    def setHorizontalSpacing(self, spacing: int) -> None:
        self._h_space = max(0, int(spacing))
        self.invalidate()

    def setVerticalSpacing(self, spacing: int) -> None:
        self._v_space = max(0, int(spacing))
        self.invalidate()

    def horizontalSpacing(self) -> int:
        return self._h_space

    def verticalSpacing(self) -> int:
        return self._v_space

    def setSpacing(self, spacing: int) -> None:
        self._h_space = max(0, int(spacing))
        self._v_space = max(0, int(spacing))
        self.invalidate()

    def addItem(self, item: QLayoutItem) -> None:
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int) -> QLayoutItem | None:
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def takeAt(self, index: int) -> QLayoutItem | None:
        if 0 <= index < len(self._items):
            return self._items.pop(index)
        return None

    def expandingDirections(self) -> Qt.Orientation:
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        height, _rows = self._do_layout(QRect(0, 0, max(1, width), 0), test_only=True)
        return height

    def row_count_for_width(self, width: int) -> int:
        _height, rows = self._do_layout(QRect(0, 0, max(1, width), 0), test_only=True)
        return rows

    def setGeometry(self, rect: QRect) -> None:
        super().setGeometry(rect)
        self._do_layout(rect, test_only=False)

    def sizeHint(self) -> QSize:
        margins = self.contentsMargins()
        total_w = 0
        max_h = 0
        visible_n = 0
        for item in self._items:
            w = item.widget()
            if w is not None and w.isHidden():
                continue
            hint = item.sizeHint()
            if visible_n > 0:
                total_w += self._h_space
            total_w += hint.width()
            max_h = max(max_h, hint.height())
            visible_n += 1
        return QSize(
            total_w + margins.left() + margins.right(),
            max(22, max_h) + margins.top() + margins.bottom(),
        )

    def minimumSize(self) -> QSize:
        margins = self.contentsMargins()
        max_h = 22
        for item in self._items:
            w = item.widget()
            if w is not None and w.isHidden():
                continue
            hint = item.sizeHint()
            max_h = max(max_h, hint.height())
        # Keep minimum width small so QSizeGrip & edge-drag can freely shrink to narrow corner mode
        return QSize(
            40 + margins.left() + margins.right(),
            max_h + margins.top() + margins.bottom(),
        )

    def _do_layout(self, rect: QRect, *, test_only: bool) -> tuple[int, int]:
        margins = self.contentsMargins()
        effective = rect.adjusted(margins.left(), margins.top(), -margins.right(), -margins.bottom())
        x = effective.x()
        y = effective.y()
        line_height = 0
        rows = 0

        for item in self._items:
            w = item.widget()
            if w is not None and w.isHidden():
                continue
            if rows == 0:
                rows = 1
            hint = item.sizeHint()
            item_w = hint.width()
            item_h = hint.height()
            if effective.width() > 0 and item_w > effective.width():
                item_w = effective.width()

            next_x = x + item_w + self._h_space
            if next_x - self._h_space > effective.right() + 1 and line_height > 0:
                x = effective.x()
                y = y + line_height + self._v_space
                next_x = x + item_w + self._h_space
                line_height = 0
                rows += 1

            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), QSize(item_w, item_h)))

            x = next_x
            line_height = max(line_height, item_h)

        total_h = (y + line_height - rect.y()) + margins.bottom()
        return max(22 + margins.top() + margins.bottom(), total_h), rows


class OverlayWindow(QWidget):
    """Translucent always-on-top desktop overlay for live packet viewing and hunting metrics."""

    def __init__(
        self,
        config: AppConfig,
        config_path: Path = DEFAULT_CONFIG_PATH,
    ) -> None:
        super().__init__()
        self._config = config
        self._config_path = config_path
        self._drag_offset: QPoint | None = None
        self._click_through = False

        # Background ring buffer kept for optional 1-click "패킷 저장" debugging
        self._captured_records: deque[CaptureRecord] = deque(maxlen=5000)

        self._db = DatabaseManager(config.db_path)
        try:
            cleaned = self._db.deduplicate_hunting_sessions()
            if cleaned > 0:
                logger.info("Cleaned %d legacy duplicate hunting session row(s) on startup.", cleaned)
        except Exception as exc:
            logger.warning("Startup duplicate hunting session cleanup skipped: %s", exc)
        self._village_catalog = VillagePriceCatalog.from_game_dir(config.game_dir)
        self._price_book = ItemPriceBook(
            path=DEFAULT_PRICE_BOOK_PATH,
            village_catalog=self._village_catalog,
            shop_bonus_pct=config.overlay.shop_bonus_pct,
        )
        self._gersang_dict = load_gersang_dict()
        self._shout_alerts = ShoutAlertManager(path=DEFAULT_SHOUT_ALERTS_PATH)
        self._mouse_clip = MouseClipManager(
            target_process=config.capture.target_process or "Gersang",
            enabled=config.overlay.auto_mouse_clip_in_battle,
        )
        self._window_pos_mgr = GameWindowPositionManager(
            enabled=config.launcher.remember_game_window_pos,
            target_process=config.capture.target_process or "Gersang.exe",
            saved_positions=config.launcher.saved_window_positions,
            on_positions_changed=self._on_game_window_positions_changed,
        )
        self._last_win_pos_sync = 0.0
        self._online_tracker = OnlineTimeTracker(
            target_process=config.capture.target_process or "Gersang.exe",
        )
        self._seen_login_info: tuple[str, float] | None = None
        self._field_overlay = FieldMonsterOverlayWindow(
            target_process=config.capture.target_process or "Gersang.exe",
            calibration=self._build_field_overlay_calibration(),
            enabled=config.overlay.field_monster_overlay_enabled,
        )
        self._unread_shout_alerts = 0
        self._shout_tab_index = 1
        self._history_tab_index = 4
        self._mini_hud_mode = False
        self._mini_responsive_tier: str = "wide"  # "wide" | "medium" | "narrow"
        self._mini_stacked: bool = False
        self._in_mini_layout_sync: bool = False
        self._mini_resizing: bool = False
        self._mini_resize_start_x: int = 0
        self._mini_resize_start_w: int = 0
        self._normal_geometry: QRect | None = None
        self._manual_hidden = False
        self._auto_hidden = False
        self._low_satiety_alerted = False
        self._saved_session_db_id: int | None = None
        self._saved_session_uid: str = ""
        self._connected_server_ip = config.capture.target_ip.strip()
        self._date_sessions_cache: list[dict[str, Any]] = []
        self._shout_history: deque[ChatEvent] = deque(maxlen=300)
        self._bazaar_toast_text: str = ""
        self._bazaar_toast_until: float = 0.0

        # Start in standby; auto-starts on battle enter when auto_start_hunting is enabled
        self._analytics = SessionAnalytics(
            start_measuring=False,
            auto_start_on_battle=config.overlay.auto_start_hunting,
            afk_timeout_sec=config.overlay.afk_pause_minutes * 60.0,
        )
        self._controller = CaptureController(self._db, self._analytics, self._price_book)

        self._hotkey_filter: _WinHotkeyFilter | None = None
        self._tray_icon: QSystemTrayIcon | None = None

        self._init_window()
        self._build_ui()
        self._connect_signals()
        self._init_tray()
        self._register_global_hotkeys()

        # Refresh hunting/market/AFK/HUD stats smoothly at 4 Hz
        self._ui_timer = QTimer(self)
        self._ui_timer.setInterval(250)
        self._ui_timer.timeout.connect(self._refresh_analytics_views)
        self._ui_timer.start()

        # Dedicated 10 Hz (100ms) watchdog for battle mouse clip & game-window focus sync
        self._clip_timer = QTimer(self)
        self._clip_timer.setInterval(100)
        self._clip_timer.timeout.connect(self._on_fast_window_tick)
        self._clip_timer.start()

        # Background 5s watchdog for seamless server-IP change / reconnect detection
        self._reconnect_timer = QTimer(self)
        self._reconnect_timer.setInterval(5000)
        self._reconnect_timer.timeout.connect(self._check_auto_reconnect)
        if os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            self._reconnect_timer.start()

        if self._config.overlay.mini_hud_mode:
            QTimer.singleShot(50, lambda: self.set_mini_hud_mode(True))

        if self._config.overlay.click_through:
            QTimer.singleShot(100, lambda: self.set_click_through(True))

        # Silently auto-connect to running Gersang.exe on launch (for shout alerts & market)
        if os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            QTimer.singleShot(450, self._try_auto_connect_on_launch)

    def _init_window(self) -> None:
        self.setWindowTitle("Gersang Packet Utility")
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setMinimumSize(460, 340)

        ov = self._config.overlay
        self.setGeometry(ov.x, ov.y, ov.width, ov.height)
        self.setWindowOpacity(max(0.35, min(1.0, ov.opacity)))

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self._container = QFrame()
        self._container.setObjectName("OverlayContainer")
        outer.addWidget(self._container)

        layout = QVBoxLayout(self._container)
        layout.setContentsMargins(9, 6, 9, 6)
        layout.setSpacing(4)
        self._container_layout = layout

        # --- Responsive Mini HUD Bar (shown only when Mini HUD mode is active, F8) ---
        self._mini_hud_bar = QFrame()
        self._mini_hud_bar.setObjectName("MiniHudBar")
        self._mini_hud_bar.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._mini_hud_bar.customContextMenuRequested.connect(self._open_mini_hud_context_menu)
        self._mini_bar_layout = QVBoxLayout(self._mini_hud_bar)
        self._mini_bar_layout.setContentsMargins(8, 5, 6, 5)
        self._mini_bar_layout.setSpacing(4)

        self._mini_top_row = QHBoxLayout()
        self._mini_top_row.setContentsMargins(0, 0, 0, 0)
        self._mini_top_row.setSpacing(5)

        self._mini_drag_grip = QLabel("⋮⋮")
        self._mini_drag_grip.setObjectName("MiniDragGrip")
        self._mini_drag_grip.setCursor(Qt.CursorShape.SizeAllCursor)
        self._mini_drag_grip.setToolTip(
            "드래그하여 이동 · 빈 공간 더블클릭: 펼치기(F8) · 우클릭: 빠른 설정 · 우측 끝 드래그: 너비 조절"
        )

        self._mini_dot = QLabel("●")
        self._mini_dot.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self._mini_dot.setToolTip("실시간 패킷 연결 상태")

        # Shown only in narrow/stacked corner-card mode for a clean header bar
        self._mini_state_label = QLabel("대기 중")
        self._mini_state_label.setStyleSheet("color: #94A3B8; font-size: 10.5px; font-weight: bold;")
        self._mini_state_label.setVisible(False)

        # Responsive wrapping pill chip container (auto-wraps onto 2+ rows when narrowed)
        self._mini_chips_host = QWidget()
        self._mini_chips_host.setMinimumWidth(0)
        self._mini_chips_host.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Preferred,
        )
        self._mini_chips_layout = _FlowLayout(self._mini_chips_host, margin=0, h_spacing=5, v_spacing=4)
        self._mini_chip_labels: list[QLabel] = []
        self._last_mini_chip_sig: tuple[tuple[str, str], ...] = ()
        self._last_mini_chip_count: int = 0

        # Kept synced in plain text for accessibility/tooltips & quick summary inspection
        self._mini_summary_label = QLabel("⏱ 00:00:00 | +0 EXP/h | 수익 0 냥 | 포만감 -")
        self._mini_summary_label.setVisible(False)

        # Action controls group (kept neatly together on right of header row)
        self._mini_controls_host = QWidget()
        self._mini_controls_layout = QHBoxLayout(self._mini_controls_host)
        self._mini_controls_layout.setContentsMargins(0, 0, 0, 0)
        self._mini_controls_layout.setSpacing(4)

        self._btn_mini_shout_badge = QPushButton("📢 0")
        self._btn_mini_shout_badge.setObjectName("MiniShoutBadge")
        self._btn_mini_shout_badge.setFixedHeight(23)
        self._btn_mini_shout_badge.setToolTip("읽지 않은 사통팔달 키워드 알림 (클릭: 사통팔달 탭 열기)")
        self._btn_mini_shout_badge.clicked.connect(self._jump_to_shout_tab_from_mini)
        self._btn_mini_shout_badge.setVisible(False)

        self._btn_mini_hunt_toggle = QPushButton("▶")
        self._btn_mini_hunt_toggle.setObjectName("StartBtn")
        self._btn_mini_hunt_toggle.setFixedSize(26, 23)
        self._btn_mini_hunt_toggle.setToolTip("사냥 시작 / 일시정지 / 이어하기")
        self._btn_mini_hunt_toggle.clicked.connect(self._on_mini_hunt_toggle)

        self._btn_mini_hunt_stop = QPushButton("■")
        self._btn_mini_hunt_stop.setObjectName("StopBtn")
        self._btn_mini_hunt_stop.setFixedSize(26, 23)
        self._btn_mini_hunt_stop.setEnabled(False)
        self._btn_mini_hunt_stop.setToolTip("사냥 종료 및 기록 저장 (1회만 저장)")
        self._btn_mini_hunt_stop.clicked.connect(self._on_hunt_stop)

        self._btn_mini_click_through = QPushButton("투과")
        self._btn_mini_click_through.setObjectName("MiniActionBtn")
        self._btn_mini_click_through.setCheckable(True)
        self._btn_mini_click_through.setFixedHeight(23)
        self._btn_mini_click_through.setToolTip("클릭 투과 전환 (활성 시 게임 클릭 통과 · 해제: F10)")
        self._btn_mini_click_through.clicked.connect(self._on_click_through_btn)

        self._btn_mini_settings = QPushButton("설정")
        self._btn_mini_settings.setObjectName("MiniActionBtn")
        self._btn_mini_settings.setFixedHeight(23)
        self._btn_mini_settings.setToolTip("미니 HUD 표시 항목 및 추적 용병 설정 (우클릭으로 빠른 토글 가능)")
        self._btn_mini_settings.clicked.connect(self._open_settings)

        self._btn_expand_hud = QPushButton("펼치기")
        self._btn_expand_hud.setObjectName("MiniExpandBtn")
        self._btn_expand_hud.setFixedHeight(23)
        self._btn_expand_hud.setToolTip("전체 오버레이 창으로 돌아가기 (F8 / 빈 공간 더블클릭)")
        self._btn_expand_hud.clicked.connect(lambda: self.set_mini_hud_mode(False))

        self._mini_controls_layout.addWidget(self._btn_mini_shout_badge)
        self._mini_controls_layout.addWidget(self._btn_mini_hunt_toggle)
        self._mini_controls_layout.addWidget(self._btn_mini_hunt_stop)
        self._mini_controls_layout.addWidget(self._btn_mini_click_through)
        self._mini_controls_layout.addWidget(self._btn_mini_settings)
        self._mini_controls_layout.addWidget(self._btn_expand_hud)

        self._mini_size_grip = QSizeGrip(self)
        self._mini_size_grip.setFixedSize(12, 16)
        self._mini_size_grip.setToolTip("드래그하여 미니창 너비 조절 (자동 반응형 줄바꿈)")

        self._mini_top_row.addWidget(self._mini_drag_grip)
        self._mini_top_row.addWidget(self._mini_dot)
        self._mini_top_row.addWidget(self._mini_state_label)
        self._mini_top_row.addWidget(self._mini_chips_host, 1)
        self._mini_top_row.addWidget(self._mini_controls_host)
        self._mini_top_row.addWidget(self._mini_size_grip, 0, Qt.AlignmentFlag.AlignBottom)

        self._mini_bottom_row = QHBoxLayout()
        self._mini_bottom_row.setContentsMargins(0, 0, 0, 0)
        self._mini_bottom_row.setSpacing(4)

        self._mini_bar_layout.addLayout(self._mini_top_row)
        self._mini_bar_layout.addLayout(self._mini_bottom_row)

        self._mini_hud_bar.setVisible(False)
        layout.addWidget(self._mini_hud_bar)

        # --- Top Title & Quick Controls Bar ---
        self._title_bar_widget = QWidget()
        title_bar = QHBoxLayout(self._title_bar_widget)
        title_bar.setContentsMargins(0, 0, 0, 0)
        title_bar.setSpacing(5)

        self._status_dot = QLabel("●")
        self._status_dot.setStyleSheet("color: #94A3B8; font-size: 12px;")
        self._title_label = QLabel("Gersang Utility · 대기 중")
        self._title_label.setObjectName("TitleLabel")

        self._btn_online_time = QPushButton("🕒 미접속")
        self._btn_online_time.setToolTip("캐릭터/클라이언트 접속 유지 시간 (클릭: 수동 초기화 메뉴)")
        self._btn_online_time.setStyleSheet(
            "QPushButton { background-color: rgba(12, 74, 110, 155); border: 1px solid rgba(56, 189, 248, 150); "
            "color: #7DD3FC; font-weight: bold; font-size: 11px; padding: 2px 7px; border-radius: 5px; }"
            "QPushButton:hover { background-color: rgba(14, 116, 144, 210); color: #E0F2FE; }"
        )
        self._btn_online_time.clicked.connect(self._open_online_time_menu)

        self._btn_mini_hud = QPushButton("미니")
        self._btn_mini_hud.setToolTip("1줄 초슬림 미니 HUD로 접기/펼치기 (전역 단축키: F8)")
        self._btn_mini_hud.clicked.connect(self.toggle_mini_hud)

        self._btn_field_overlay = QPushButton("🎯 몹표시")
        self._btn_field_overlay.setCheckable(True)
        self._btn_field_overlay.setChecked(self._config.overlay.field_monster_overlay_enabled)
        self._btn_field_overlay.setToolTip(
            "전투 가능한 필드 몬스터만 게임 창 위 클릭 투과 링으로 표시합니다 (전투 중 몹 자동 제외 · 설정에서 좌표 미세 보정 가능)"
        )
        self._btn_field_overlay.toggled.connect(self._on_field_overlay_toggled)

        self._btn_save_packets = QPushButton("패킷 저장")
        self._btn_save_packets.setToolTip(
            "추가 패킷 분석이 필요할 때 최근 수집된 패킷 덤프를 captures/ 폴더에 저장합니다"
        )
        self._btn_save_packets.clicked.connect(self._export_packet_dump)

        self._btn_settings = QPushButton("설정")
        self._btn_settings.clicked.connect(self._open_settings)

        self._btn_click_through = QPushButton("투과")
        self._btn_click_through.setCheckable(True)
        self._btn_click_through.setToolTip("마우스 클릭 투과 전환 (전역 단축키: F10)")
        self._btn_click_through.clicked.connect(self._on_click_through_btn)

        self._btn_hide = QPushButton("—")
        self._btn_hide.setFixedWidth(26)
        self._btn_hide.setToolTip("오버레이 숨기기 (전역 단축키: F9)")
        self._btn_hide.clicked.connect(self.toggle_visibility)

        self._btn_close = QPushButton("✕")
        self._btn_close.setFixedWidth(26)
        self._btn_close.setObjectName("DangerBtn")
        self._btn_close.clicked.connect(self.close)

        title_bar.addWidget(self._status_dot)
        title_bar.addWidget(self._title_label, 1)
        title_bar.addWidget(self._btn_online_time)
        title_bar.addWidget(self._btn_mini_hud)
        title_bar.addWidget(self._btn_field_overlay)
        title_bar.addWidget(self._btn_save_packets)
        title_bar.addWidget(self._btn_settings)
        title_bar.addWidget(self._btn_click_through)
        title_bar.addWidget(self._btn_hide)
        title_bar.addWidget(self._btn_close)
        layout.addWidget(self._title_bar_widget)

        # --- Main User Tabs (Packet Monitor hidden from normal user UI) ---
        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_hunting_tab(), "사냥 / 수익")
        self._shout_tab_index = self._tabs.addTab(self._build_shout_tab(), "사통팔달")
        self._tabs.addTab(self._build_market_tab(), "시세 트래커")
        self._tabs.addTab(self._build_bazaar_tab(), "저잣거리")
        self._history_tab_index = self._tabs.addTab(self._build_history_tab(), "사냥 기록")
        self._launcher_tab = LauncherTab(
            config=self._config,
            config_path=self._config_path,
            window_pos_mgr=self._window_pos_mgr,
            parent=self,
        )
        self._launcher_tab_index = self._tabs.addTab(self._launcher_tab, "접속 · 패치")
        self._tabs.currentChanged.connect(self._on_tab_changed)
        layout.addWidget(self._tabs, 1)

        # --- Bottom Status & Resize Grip ---
        self._footer_widget = QWidget()
        self._footer_widget.setMinimumHeight(18)
        footer = QHBoxLayout(self._footer_widget)
        footer.setContentsMargins(2, 0, 0, 0)
        admin_text = "관리자" if is_windows_admin() else "일반권한"
        npcap_text = "Npcap OK" if check_npcap_installed() else "Npcap 미설치"
        self._footer_label = QLabel(
            f"환경: {admin_text} · {npcap_text} | F8 미니 · F9 숨기기 · F10 투과 · F11 마우스해제"
        )
        self._footer_label.setObjectName("FooterLabel")
        footer.addWidget(self._footer_label, 1)
        footer.addWidget(QSizeGrip(self._container), 0, Qt.AlignmentFlag.AlignBottom | Qt.AlignmentFlag.AlignRight)
        layout.addWidget(self._footer_widget)

        self._apply_stylesheet()

    def _build_hunting_tab(self) -> QWidget:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(4, 6, 4, 4)
        vbox.setSpacing(6)

        # --- Dedicated Hunting Measurement Controls (Start / Pause / Finish&Save / Reset) ---
        ctrl_frame = QFrame()
        ctrl_frame.setObjectName("ControlBar")
        ctrl_row = QHBoxLayout(ctrl_frame)
        ctrl_row.setContentsMargins(8, 6, 8, 6)
        ctrl_row.setSpacing(5)

        self._btn_hunt_start = QPushButton("▶ 사냥 시작")
        self._btn_hunt_start.setObjectName("StartBtn")
        self._btn_hunt_start.setToolTip(
            "새 사냥 측정을 시작합니다. (일시정지 상태에서는 이어하기, 종료 후에는 새 사냥으로 0부터 시작)"
        )
        self._btn_hunt_start.clicked.connect(self._on_hunt_start)

        self._btn_hunt_pause = QPushButton("⏸ 일시정지")
        self._btn_hunt_pause.setObjectName("PauseBtn")
        self._btn_hunt_pause.setEnabled(False)
        self._btn_hunt_pause.setToolTip(
            "기록을 저장하지 않고 타이머와 집계만 잠시 멈춥니다. 마을 정비 후 [▶ 이어하기]로 계속 측정할 수 있습니다."
        )
        self._btn_hunt_pause.clicked.connect(self._on_hunt_pause)

        self._btn_hunt_stop = QPushButton("■ 종료·저장")
        self._btn_hunt_stop.setObjectName("StopBtn")
        self._btn_hunt_stop.setEnabled(False)
        self._btn_hunt_stop.setToolTip(
            "이번 사냥을 최종 마무리하고 사냥 기록에 1회만 저장합니다. 다음 사냥은 0부터 새로 시작됩니다."
        )
        self._btn_hunt_stop.clicked.connect(self._on_hunt_stop)

        btn_reset = QPushButton("↺ 초기화")
        btn_reset.setToolTip("현재 화면의 시간·경험치·드랍·수익을 저장하지 않고 0으로 초기화합니다")
        btn_reset.clicked.connect(self._reset_hunting_stats)

        self._lbl_live_badge = QLabel("● 대기 중")
        self._lbl_live_badge.setStyleSheet("color: #94A3B8; font-weight: bold;")

        ctrl_row.addWidget(self._btn_hunt_start)
        ctrl_row.addWidget(self._btn_hunt_pause)
        ctrl_row.addWidget(self._btn_hunt_stop)
        ctrl_row.addWidget(btn_reset)
        ctrl_row.addStretch(1)
        ctrl_row.addWidget(self._lbl_live_badge)
        vbox.addWidget(ctrl_frame)

        # Quick Hunting Options Row (Hunting Ground Memo, Satiety, Battle Auto Mouse Clip)
        opt_bar = QHBoxLayout()
        opt_bar.setContentsMargins(2, 0, 2, 0)
        opt_bar.setSpacing(6)

        self._ground_edit = QLineEdit()
        self._ground_edit.setPlaceholderText("사냥터 메모 (예: 화룡의 둥지)")
        self._ground_edit.setMaximumWidth(170)
        self._ground_edit.setToolTip("사냥 종료 시 캘린더 기록 및 사냥터별 효율 비교에 저장되는 이름입니다")

        self._chk_mouse_clip = QCheckBox("전투 마우스가두기")
        self._chk_mouse_clip.setChecked(self._config.overlay.auto_mouse_clip_in_battle)
        self._chk_mouse_clip.setToolTip(
            "전투 진입 시(0x044E/0x03F0) 게임 창 안에 마우스를 가두고, 전투 종료 시(0x0FA4) 자동으로 해제합니다.\n"
            "Alt+Tab으로 창 전환 시 자동 해제되며, F11로 즉시 해제할 수 있습니다."
        )
        self._chk_mouse_clip.toggled.connect(self._on_mouse_clip_toggled)

        self._lbl_satiety = QLabel("포만감: -")
        self._lbl_satiety.setStyleSheet("color: #38BDF8; font-weight: bold; font-size: 11px;")

        self._lbl_mouse_clip_status = QLabel("")
        self._lbl_mouse_clip_status.setObjectName("SubStatLabel")

        opt_bar.addWidget(self._ground_edit)
        opt_bar.addWidget(self._chk_mouse_clip)
        opt_bar.addStretch(1)
        opt_bar.addWidget(self._lbl_satiety)
        opt_bar.addWidget(self._lbl_mouse_clip_status)
        vbox.addLayout(opt_bar)

        # Live Field Map HUD Bar (nearby players + pre-battle field monsters + name button)
        map_row = QHBoxLayout()
        map_row.setContentsMargins(0, 0, 0, 0)
        map_row.setSpacing(5)
        self._lbl_map_hud = QLabel("현재 맵 정보 대기 중 (필드 이동 시 주변 유저·몬스터 자동 표시)")
        self._lbl_map_hud.setStyleSheet(
            "background-color: rgba(30, 41, 59, 175); border: 1px solid rgba(71, 85, 105, 110); "
            "border-radius: 5px; padding: 3px 7px; color: #CBD5E1; font-size: 11px;"
        )
        btn_map_name = QPushButton("맵/몹 이름")
        btn_map_name.setToolTip("현재 맵과 필드에 보이는 몬스터의 한글 이름을 등록합니다 (영구 저장)")
        btn_map_name.clicked.connect(self._edit_map_and_monster_names)
        map_row.addWidget(self._lbl_map_hud, 1)
        map_row.addWidget(btn_map_name)
        vbox.addLayout(map_row)

        # --- Top KPI Cards (color-coded with integrated sub-metrics for clean scannability) ---
        grid = QGridLayout()
        grid.setSpacing(6)

        self._lbl_elapsed, self._lbl_elapsed_sub = self._make_kpi_card(
            "⏱ 사냥 측정 시간",
            "00:00:00",
            grid,
            0,
            0,
            accent="#94A3B8",
            value_color="#F8FAFC",
            sub_initial="전투 0회 · 처치 0마리",
        )
        self._lbl_total_exp, self._lbl_total_exp_sub = self._make_kpi_card(
            "⚡ 총 획득 경험치",
            "+0 EXP",
            grid,
            0,
            1,
            accent="#4ADE80",
            value_color="#4ADE80",
            sub_initial="시간당 +0 EXP/h",
        )
        self._lbl_total_rev, self._lbl_total_rev_sub = self._make_kpi_card(
            "💰 누적 수익 (상재/육의전+금전)",
            "0 냥",
            grid,
            1,
            0,
            accent="#FACC15",
            value_color="#FACC15",
            sub_initial="금전 0 + 아이템 0",
        )
        self._lbl_rev_hr, self._lbl_rev_hr_sub = self._make_kpi_card(
            "📈 시간당 수익",
            "0 냥/h",
            grid,
            1,
            1,
            accent="#38BDF8",
            value_color="#38BDF8",
            sub_initial="수신 대기",
        )
        vbox.addLayout(grid)

        # Hidden summary label kept synced for compatibility
        self._lbl_hunt_detail = QLabel("")
        self._lbl_hunt_detail.setVisible(False)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # --- Middle: Per-Unit (Main + Mercenaries) EXP Table + Pinned Mercenary Highlight ---
        unit_panel = QWidget()
        unit_box = QVBoxLayout(unit_panel)
        unit_box.setContentsMargins(0, 0, 0, 0)
        unit_box.setSpacing(4)

        unit_hdr_row = QHBoxLayout()
        unit_hdr_row.setContentsMargins(0, 0, 0, 0)
        unit_hdr_row.setSpacing(6)
        unit_hdr_lbl = QLabel("본캐 / 용병별 실시간 경험치 (더블클릭 시 ★추적 고정)")
        unit_hdr_lbl.setStyleSheet("color: #CBD5E1; font-weight: bold; font-size: 11px;")

        pin_lbl = QLabel("★ 추적:")
        pin_lbl.setStyleSheet("color: #4ADE80; font-weight: bold; font-size: 11px;")

        self._pin_unit_combo = QComboBox()
        self._pin_unit_combo.setEditable(True)
        self._pin_unit_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self._pin_unit_combo.setMinimumWidth(118)
        self._pin_unit_combo.setMaximumWidth(155)
        self._pin_unit_combo.setToolTip(
            "집중 추적할 용병 이름(예: 증장천왕)을 선택하거나 직접 입력 후 Enter를 누르세요.\n"
            "미니 HUD와 상단 배너에 누적 경험치가 고정 표시됩니다."
        )
        if self._pin_unit_combo.lineEdit() is not None:
            self._pin_unit_combo.lineEdit().setPlaceholderText("예: 증장천왕")
            self._pin_unit_combo.lineEdit().editingFinished.connect(self._on_pin_combo_committed)
        self._pin_unit_combo.activated.connect(lambda _idx: self._on_pin_combo_committed())
        self._sync_pin_unit_combo_items(())

        unit_hdr_row.addWidget(unit_hdr_lbl, 1)
        unit_hdr_row.addWidget(pin_lbl)
        unit_hdr_row.addWidget(self._pin_unit_combo)
        unit_box.addLayout(unit_hdr_row)

        self._lbl_pinned_unit_banner = QLabel("")
        self._lbl_pinned_unit_banner.setObjectName("PinnedBanner")
        self._lbl_pinned_unit_banner.setVisible(False)
        unit_box.addWidget(self._lbl_pinned_unit_banner)

        self._unit_exp_table = QTableWidget(0, 4)
        self._unit_exp_table.setHorizontalHeaderLabels(["본캐 / 용병", "누적 획득 EXP", "시간당 EXP", "직전 전투"])
        self._style_data_table(self._unit_exp_table, row_height=24)
        u_hdr = self._unit_exp_table.horizontalHeader()
        u_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 4):
            u_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._unit_exp_table.cellDoubleClicked.connect(self._on_unit_row_double_clicked)
        unit_box.addWidget(self._unit_exp_table, 1)

        # --- Bottom: Acquired Items & Cumulative Earnings (Shop Default / Custom Market) ---
        drop_panel = QWidget()
        drop_box = QVBoxLayout(drop_panel)
        drop_box.setContentsMargins(0, 0, 0, 0)
        drop_box.setSpacing(3)

        drop_bar = QHBoxLayout()
        drop_bar.setSpacing(5)
        self._lbl_drop_header = QLabel(self._format_drop_header_text())
        self._lbl_drop_header.setObjectName("SectionTitle")

        btn_edit_price = QPushButton("육의전가 설정")
        btn_edit_price.setToolTip("선택한 획득 아이템의 가격 기준을 육의전가로 직접 설정합니다")
        btn_edit_price.clicked.connect(self._edit_selected_drop_price)

        btn_revert_shop = QPushButton("상재가로 복원")
        btn_revert_shop.setToolTip("선택한 아이템을 다시 거상 상재가 기준으로 되돌립니다")
        btn_revert_shop.clicked.connect(self._revert_selected_drop_to_shop)

        drop_bar.addWidget(self._lbl_drop_header, 1)
        drop_bar.addWidget(btn_edit_price)
        drop_bar.addWidget(btn_revert_shop)
        drop_box.addLayout(drop_bar)

        self._drop_table = QTableWidget(0, 5)
        self._drop_table.setHorizontalHeaderLabels(["아이템", "수량", "기준", "단가", "누적 수익"])
        self._style_data_table(self._drop_table, row_height=24)
        d_hdr = self._drop_table.horizontalHeader()
        d_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        d_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        d_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self._drop_table.setColumnWidth(2, 60)
        d_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        d_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._drop_table.cellDoubleClicked.connect(lambda _r, _c: self._edit_selected_drop_price())
        drop_box.addWidget(self._drop_table, 1)

        splitter.addWidget(unit_panel)
        splitter.addWidget(drop_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        vbox.addWidget(splitter, 1)

        return tab

    def _build_shout_tab(self) -> QWidget:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(4, 6, 4, 4)
        vbox.setSpacing(6)

        # Compact Keyword Input & Clickable Chip Tag Card
        kw_card = QFrame()
        kw_card.setObjectName("ControlBar")
        kw_box = QVBoxLayout(kw_card)
        kw_box.setContentsMargins(8, 6, 8, 6)
        kw_box.setSpacing(5)

        input_row = QHBoxLayout()
        input_row.setSpacing(5)
        self._shout_kw_edit = QLineEdit()
        self._shout_kw_edit.setPlaceholderText("+ 포함 알림 키워드 (예: 종리권, 결빙석)")
        self._shout_kw_edit.returnPressed.connect(self._add_shout_keyword)

        btn_add_kw = QPushButton("+알림")
        btn_add_kw.setObjectName("PrimaryBtn")
        btn_add_kw.setToolTip("입력한 키워드(쉼표 구분 가능)가 사통팔달에 올라오면 알림을 띄웁니다")
        btn_add_kw.clicked.connect(self._add_shout_keyword)

        self._shout_ex_edit = QLineEdit()
        self._shout_ex_edit.setPlaceholderText("- 제외 단어 (예: 삽니다, 매입)")
        self._shout_ex_edit.returnPressed.connect(self._add_shout_exclude_keyword)

        btn_add_ex = QPushButton("+제외")
        btn_add_ex.setToolTip("입력한 단어가 포함된 글은 알림에서 제외합니다")
        btn_add_ex.clicked.connect(self._add_shout_exclude_keyword)

        input_row.addWidget(self._shout_kw_edit, 3)
        input_row.addWidget(btn_add_kw)
        input_row.addWidget(self._shout_ex_edit, 2)
        input_row.addWidget(btn_add_ex)
        kw_box.addLayout(input_row)

        # Clickable removable keyword pill row (1-click ✕ removal!)
        self._shout_chips_host = QWidget()
        self._shout_chips_layout = QHBoxLayout(self._shout_chips_host)
        self._shout_chips_layout.setContentsMargins(0, 0, 0, 0)
        self._shout_chips_layout.setSpacing(4)
        kw_box.addWidget(self._shout_chips_host)

        # Hidden legacy combos kept synced for internal helper compatibility
        self._shout_kw_combo = QComboBox()
        self._shout_kw_combo.setVisible(False)
        self._shout_ex_combo = QComboBox()
        self._shout_ex_combo.setVisible(False)
        vbox.addWidget(kw_card)

        # Segmented Trade Filter + Live Search + Alert Toggles
        filter_row = QHBoxLayout()
        filter_row.setSpacing(4)

        self._shout_trade_filter = "all"
        self._shout_trade_group = QButtonGroup(self)
        self._shout_trade_group.setExclusive(True)
        for key, text, tip in (
            ("all", "전체", "모든 사통팔달 표시"),
            ("sell", "판매", "'팝니다 / ㅍ / 판매' 글만 모아보기"),
            ("buy", "구매", "'삽니다 / ㅅ / 구매' 글만 모아보기"),
        ):
            btn = QPushButton(text)
            btn.setObjectName("SegBtn")
            btn.setCheckable(True)
            btn.setChecked(key == "all")
            btn.setToolTip(tip)
            btn.clicked.connect(lambda _chk, k=key: self._set_shout_trade_filter(k))
            self._shout_trade_group.addButton(btn)
            filter_row.addWidget(btn)

        self._chk_shout_only_match = QCheckBox("매칭만")
        self._chk_shout_only_match.setChecked(False)
        self._chk_shout_only_match.setToolTip("등록한 알림 키워드에 매칭된 사통팔달만 모아봅니다")
        self._chk_shout_only_match.toggled.connect(self._rebuild_shout_table)

        self._shout_search_edit = QLineEdit()
        self._shout_search_edit.setPlaceholderText("🔍 내용·작성자 검색...")
        self._shout_search_edit.textChanged.connect(self._rebuild_shout_table)

        self._chk_shout_sound = QCheckBox("소리")
        self._chk_shout_sound.setChecked(self._shout_alerts.sound_enabled)
        self._chk_shout_sound.toggled.connect(self._on_shout_sound_toggled)

        self._chk_shout_toast = QCheckBox("팝업")
        self._chk_shout_toast.setChecked(self._shout_alerts.toast_enabled)
        self._chk_shout_toast.toggled.connect(self._on_shout_toast_toggled)

        filter_row.addWidget(self._chk_shout_only_match)
        filter_row.addWidget(self._shout_search_edit, 1)
        filter_row.addWidget(self._chk_shout_sound)
        filter_row.addWidget(self._chk_shout_toast)
        vbox.addLayout(filter_row)

        # Status & Quick Action Bar
        act_row = QHBoxLayout()
        act_row.setSpacing(5)
        self._lbl_shout_kw_summary = QLabel("")
        self._lbl_shout_kw_summary.setObjectName("SubStatLabel")

        btn_copy_nick = QPushButton("📋 /to 복사")
        btn_copy_nick.setToolTip("선택한 작성자에게 바로 귓속말할 수 있게 '/to 닉네임 '을 복사합니다 (행 더블클릭 가능)")
        btn_copy_nick.clicked.connect(self._copy_selected_shout_nick)

        btn_clear_shout = QPushButton("비우기")
        btn_clear_shout.clicked.connect(self._clear_shout_feed)

        act_row.addWidget(self._lbl_shout_kw_summary, 1)
        act_row.addWidget(btn_copy_nick)
        act_row.addWidget(btn_clear_shout)
        vbox.addLayout(act_row)

        # Live shout feed table
        self._shout_table = QTableWidget(0, 4)
        self._shout_table.setHorizontalHeaderLabels(["시간", "작성자", "사통팔달 내용", "알림"])
        self._style_data_table(self._shout_table, row_height=25)
        s_hdr = self._shout_table.horizontalHeader()
        s_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        s_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self._shout_table.cellDoubleClicked.connect(lambda _r, _c: self._copy_selected_shout_nick())
        vbox.addWidget(self._shout_table, 1)

        self._refresh_shout_keywords_ui()
        return tab

    def _build_market_tab(self) -> QWidget:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(4, 6, 4, 4)
        vbox.setSpacing(6)

        # Unified Search, Filter, Sort & Actions Card
        mkt_card = QFrame()
        mkt_card.setObjectName("ControlBar")
        mkt_box = QVBoxLayout(mkt_card)
        mkt_box.setContentsMargins(8, 6, 8, 6)
        mkt_box.setSpacing(5)

        search_row = QHBoxLayout()
        search_row.setSpacing(5)
        self._market_filter_edit = QLineEdit()
        self._market_filter_edit.setPlaceholderText("🔍 아이템 이름 또는 코드(ITEM#) 검색...")
        self._market_filter_edit.textChanged.connect(self._refresh_analytics_views)

        self._market_type_combo = QComboBox()
        self._market_type_combo.addItem("전체", "all")
        self._market_type_combo.addItem("육의전", "market")
        self._market_type_combo.addItem("상재가", "shop")
        self._market_type_combo.currentIndexChanged.connect(self._refresh_analytics_views)

        self._market_sort_combo = QComboBox()
        self._market_sort_combo.addItem("최근순", "recent")
        self._market_sort_combo.addItem("최저가↑", "min_asc")
        self._market_sort_combo.addItem("최저가↓", "min_desc")
        self._market_sort_combo.addItem("이름순", "name")
        self._market_sort_combo.setToolTip("시세 목록 정렬 기준")
        self._market_sort_combo.currentIndexChanged.connect(self._refresh_analytics_views)

        btn_clear_mkt = QPushButton("비우기")
        btn_clear_mkt.setToolTip("시세 트래커 목록만 비웁니다 (사냥 측정 및 저장된 단가 사전은 유지)")
        btn_clear_mkt.clicked.connect(self._clear_market_tracker)

        search_row.addWidget(self._market_filter_edit, 1)
        search_row.addWidget(self._market_type_combo)
        search_row.addWidget(self._market_sort_combo)
        search_row.addWidget(btn_clear_mkt)
        mkt_box.addLayout(search_row)

        act_row = QHBoxLayout()
        act_row.setSpacing(5)
        btn_apply_mkt = QPushButton("★ 최저가로 적용")
        btn_apply_mkt.setObjectName("PrimaryBtn")
        btn_apply_mkt.setToolTip("선택한 아이템의 육의전 최저가를 사냥 수익 단가로 즉시 설정합니다 (행 더블클릭 가능)")
        btn_apply_mkt.clicked.connect(self._apply_selected_market_item_price)

        btn_load_village = QPushButton("상재가 불러오기")
        btn_load_village.setToolTip("거상 로컬 마을 상점 데이터(상재 보너스 반영)를 시세 목록에 불러옵니다")
        btn_load_village.clicked.connect(self._load_village_shop_prices)

        btn_import_dict = QPushButton("사전 가져오기")
        btn_import_dict.setToolTip("CSV/JSON 아이템 사전(item_id, name, shop_price)을 불러와 일괄 등록합니다")
        btn_import_dict.clicked.connect(self._import_item_catalog)

        btn_gerinee = QPushButton("거리니닷컴 ↗")
        btn_gerinee.setToolTip("브라우저에서 온라인 육의전(gerinee.com/trade) 열기")
        btn_gerinee.clicked.connect(lambda: webbrowser.open("https://gerinee.com/trade"))

        act_row.addWidget(btn_apply_mkt)
        act_row.addWidget(btn_load_village)
        act_row.addWidget(btn_import_dict)
        act_row.addStretch(1)
        act_row.addWidget(btn_gerinee)
        mkt_box.addLayout(act_row)
        vbox.addWidget(mkt_card)

        self._lbl_market_summary = QLabel(
            "인게임 육의전에서 아이템을 검색하면 시세가 자동 기록됩니다 · 행 더블클릭으로 최저가 적용"
        )
        self._lbl_market_summary.setObjectName("SubStatLabel")
        vbox.addWidget(self._lbl_market_summary)

        self._market_table = QTableWidget(0, 6)
        self._market_table.setHorizontalHeaderLabels(["아이템", "최저가", "변동", "최근 ~ 최고", "유형", "포착"])
        self._style_data_table(self._market_table, row_height=25)
        m_hdr = self._market_table.horizontalHeader()
        m_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 6):
            m_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._market_table.cellDoubleClicked.connect(lambda _r, _c: self._apply_selected_market_item_price())
        vbox.addWidget(self._market_table, 1)

        return tab

    def _build_bazaar_tab(self) -> QWidget:
        """Build live 저잣거리 (private buy/sell stall) browser decoded from 0x0407 / 0x03F9."""
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(4, 6, 4, 4)
        vbox.setSpacing(6)

        # Unified Bazaar Filter & Actions Card
        bz_card = QFrame()
        bz_card.setObjectName("ControlBar")
        bz_box = QVBoxLayout(bz_card)
        bz_box.setContentsMargins(8, 6, 8, 6)
        bz_box.setSpacing(5)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(5)
        self._bazaar_filter_edit = QLineEdit()
        self._bazaar_filter_edit.setPlaceholderText("🔍 아이템명, 코드(ITEM#), 용병, 상점 주인 검색...")
        self._bazaar_filter_edit.textChanged.connect(self._refresh_analytics_views)

        self._bazaar_type_combo = QComboBox()
        self._bazaar_type_combo.addItem("거래 전체", "all")
        self._bazaar_type_combo.addItem("판매 좌판", "sell")
        self._bazaar_type_combo.addItem("구매 좌판", "buy")
        self._bazaar_type_combo.currentIndexChanged.connect(self._refresh_analytics_views)

        self._bazaar_kind_combo = QComboBox()
        self._bazaar_kind_combo.addItem("품목 전체", "all")
        self._bazaar_kind_combo.addItem("아이템만", "item")
        self._bazaar_kind_combo.addItem("용병만", "merc")
        self._bazaar_kind_combo.currentIndexChanged.connect(self._refresh_analytics_views)

        filter_row.addWidget(self._bazaar_filter_edit, 1)
        filter_row.addWidget(self._bazaar_type_combo)
        filter_row.addWidget(self._bazaar_kind_combo)
        bz_box.addLayout(filter_row)

        act_row = QHBoxLayout()
        act_row.setSpacing(5)
        self._lbl_bazaar_summary = QLabel(
            "저잣거리 입장 시 주변 좌판의 구매·판매 품목이 자동으로 표시됩니다."
        )
        self._lbl_bazaar_summary.setStyleSheet("color: #CBD5E1; font-size: 11px; font-weight: bold;")

        btn_bazaar_name = QPushButton("이름 등록")
        btn_bazaar_name.setToolTip("선택한 아이템 코드에 한글 이름 및 육의전가를 등록합니다 (아이템 행 더블클릭)")
        btn_bazaar_name.clicked.connect(self._edit_selected_bazaar_item)

        btn_bazaar_whisper = QPushButton("📋 /to 복사")
        btn_bazaar_whisper.setToolTip("선택한 상점 주인 닉네임을 '/to 닉네임 ' 형식으로 복사합니다 (용병·작성자 더블클릭)")
        btn_bazaar_whisper.clicked.connect(self._copy_selected_bazaar_seller)

        act_row.addWidget(self._lbl_bazaar_summary, 1)
        act_row.addWidget(btn_bazaar_name)
        act_row.addWidget(btn_bazaar_whisper)
        bz_box.addLayout(act_row)
        vbox.addWidget(bz_card)

        self._bazaar_table = QTableWidget(0, 5)
        self._bazaar_table.setHorizontalHeaderLabels(["구분", "아이템 / 용병", "유형", "좌표", "상점 / 작성자"])
        self._style_data_table(self._bazaar_table, row_height=25)
        b_hdr = self._bazaar_table.horizontalHeader()
        b_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for col in (0, 2, 3, 4):
            b_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._bazaar_table.cellDoubleClicked.connect(self._on_bazaar_cell_double_clicked)
        vbox.addWidget(self._bazaar_table, 1)

        bz_hint = QLabel("💡 아이템 더블클릭: 이름·가격 등록  |  용병 · 상점 주인 더블클릭: /to 귓속말 복사")
        bz_hint.setObjectName("SubStatLabel")
        vbox.addWidget(bz_hint)

        return tab

    def _build_history_tab(self) -> QWidget:
        """Build Calendar-based Hunting History & Hunting Ground Efficiency Comparison tab."""
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(4, 6, 4, 4)
        vbox.setSpacing(6)

        # Full-Width Action Toolbar Card
        hdr_card = QFrame()
        hdr_card.setObjectName("ControlBar")
        hdr_bar = QHBoxLayout(hdr_card)
        hdr_bar.setContentsMargins(8, 5, 8, 5)
        hdr_bar.setSpacing(5)

        self._lbl_selected_date = QLabel("📅 선택 날짜 기록")
        self._lbl_selected_date.setStyleSheet("color: #F8FAFC; font-weight: bold; font-size: 12px;")

        btn_today = QPushButton("오늘")
        btn_today.setToolTip("캘린더를 오늘 날짜로 이동합니다")
        btn_today.clicked.connect(self._jump_calendar_today)

        btn_edit_ground = QPushButton("사냥터 수정")
        btn_edit_ground.setToolTip("선택한 기록의 사냥터 이름을 변경합니다 (행 더블클릭 가능)")
        btn_edit_ground.clicked.connect(self._edit_selected_history_ground)

        btn_dedup = QPushButton("중복 정리")
        btn_dedup.setToolTip("동일 사냥 세션이 중복 저장된 이전 기록을 하나로 정리합니다")
        btn_dedup.clicked.connect(self._deduplicate_history_sessions)

        btn_del_session = QPushButton("삭제")
        btn_del_session.setObjectName("DangerBtn")
        btn_del_session.clicked.connect(self._delete_selected_history_session)

        self._btn_history_export = QPushButton("📤 백업")
        self._btn_history_export.setToolTip("저장 데이터(설정·사냥 기록·단가·사통팔달·사전)를 ZIP으로 내보내기")
        self._btn_history_export.clicked.connect(self._export_user_data_dialog)

        self._btn_history_import = QPushButton("📥 복원")
        self._btn_history_import.setToolTip("백업 ZIP 파일에서 저장 데이터 가져오기 (병합 / 덮어쓰기)")
        self._btn_history_import.clicked.connect(self._import_user_data_dialog)

        hdr_bar.addWidget(self._lbl_selected_date, 1)
        hdr_bar.addWidget(btn_today)
        hdr_bar.addWidget(btn_edit_ground)
        hdr_bar.addWidget(btn_dedup)
        hdr_bar.addWidget(self._btn_history_export)
        hdr_bar.addWidget(self._btn_history_import)
        hdr_bar.addWidget(btn_del_session)
        vbox.addWidget(hdr_card)

        # 3 Mini Daily KPI Cards + Hidden plain summary kept synced
        day_grid = QGridLayout()
        day_grid.setSpacing(6)
        self._lbl_day_time, _ = self._make_kpi_card(
            "⏱ 일별 사냥 시간", "0분 (0회)", day_grid, 0, 0, accent="#94A3B8", value_color="#F8FAFC"
        )
        pinned_hdr = self._config.overlay.pinned_unit_name.strip() or "대표 용병"
        self._lbl_day_exp, _ = self._make_kpi_card(
            f"★ {pinned_hdr} 누적 EXP", "+0", day_grid, 0, 1, accent="#4ADE80", value_color="#4ADE80"
        )
        self._lbl_day_exp_title = (
            self._lbl_day_exp.parentWidget().findChild(QLabel, "KpiTitle")
            if self._lbl_day_exp.parentWidget() is not None
            else None
        )
        self._lbl_day_rev, _ = self._make_kpi_card(
            "💰 일별 누적 수익", "0 냥", day_grid, 0, 2, accent="#FACC15", value_color="#FACC15"
        )
        for lbl in (self._lbl_day_time, self._lbl_day_exp, self._lbl_day_rev):
            lbl.setStyleSheet(lbl.styleSheet().replace("15px", "13px"))
        vbox.addLayout(day_grid)

        self._lbl_daily_summary = QLabel("선택 날짜 총합: 기록 없음")
        self._lbl_daily_summary.setVisible(False)

        top_splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Compact Calendar widget with recorded dates highlighted
        self._history_calendar = QCalendarWidget()
        self._history_calendar.setGridVisible(True)
        self._history_calendar.setVerticalHeaderFormat(QCalendarWidget.VerticalHeaderFormat.NoVerticalHeader)
        self._history_calendar.setMinimumWidth(205)
        self._history_calendar.setMaximumHeight(180)
        self._history_calendar.selectionChanged.connect(self._on_calendar_date_selected)
        self._history_calendar.currentPageChanged.connect(
            lambda _y, _m: self._highlight_calendar_month()
        )
        top_splitter.addWidget(self._history_calendar)

        # Right: Clean Sessions table (starred mercenary EXP & cumulative revenue — no /h)
        self._date_sessions_table = QTableWidget(0, 5)
        self._date_sessions_table.setHorizontalHeaderLabels(
            ["종료", "사냥터", "시간", f"★ {pinned_hdr} EXP", "누적 수익"]
        )
        self._style_data_table(self._date_sessions_table, row_height=24)
        ds_hdr = self._date_sessions_table.horizontalHeader()
        ds_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for col in (0, 2, 3, 4):
            ds_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._date_sessions_table.itemSelectionChanged.connect(self._on_history_session_selected)
        self._date_sessions_table.cellDoubleClicked.connect(lambda _r, _c: self._edit_selected_history_ground())
        top_splitter.addWidget(self._date_sessions_table)

        top_splitter.setStretchFactor(0, 2)
        top_splitter.setStretchFactor(1, 3)
        vbox.addWidget(top_splitter, 2)

        # Selected session details card (pinned mercenary first + top units + drops with values)
        self._lbl_session_detail = QLabel("캘린더에서 날짜를 선택하고 기록을 클릭하면 상세 내역(용병 EXP·드랍)이 표시됩니다.")
        self._lbl_session_detail.setWordWrap(True)
        self._lbl_session_detail.setStyleSheet(
            "background-color: rgba(24, 35, 54, 215); border: 1px solid rgba(71, 85, 105, 145); "
            "border-left: 3px solid #38BDF8; border-radius: 6px; padding: 6px 9px; "
            "color: #E2E8F0; font-size: 11px;"
        )
        vbox.addWidget(self._lbl_session_detail)

        # Bottom: Hunting Ground Cumulative Record Table (no /h columns)
        cmp_lbl = QLabel("🏆 사냥터별 누적 기록 (누적 수익순)")
        cmp_lbl.setObjectName("SectionTitle")
        vbox.addWidget(cmp_lbl)

        self._ground_compare_table = QTableWidget(0, 5)
        self._ground_compare_table.setHorizontalHeaderLabels(
            ["사냥터", "횟수", "총 시간", f"★ {pinned_hdr} 누적 EXP", "누적 수익"]
        )
        self._style_data_table(self._ground_compare_table, row_height=24)
        cg_hdr = self._ground_compare_table.horizontalHeader()
        cg_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 5):
            cg_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        vbox.addWidget(self._ground_compare_table, 1)

        self._refresh_history_views()
        return tab

    def _style_data_table(self, table: QTableWidget, *, row_height: int = 25) -> None:
        """Apply consistent modern dark gaming-HUD styling to all data tables."""
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(row_height)
        table.horizontalHeader().setHighlightSections(False)
        table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )

    def _make_kpi_card(
        self,
        title: str,
        initial: str,
        grid: QGridLayout,
        row: int,
        col: int,
        *,
        accent: str = "#38BDF8",
        value_color: str = "#F8FAFC",
        sub_initial: str = "",
    ) -> tuple[QLabel, QLabel]:
        card = QFrame()
        card.setObjectName("KpiCard")
        card.setStyleSheet(
            f"#KpiCard {{ "
            f"background-color: rgba(30, 41, 59, 210); "
            f"border: 1px solid rgba(71, 85, 105, 130); "
            f"border-left: 3px solid {accent}; "
            f"border-radius: 6px; "
            f"}}"
        )
        v = QVBoxLayout(card)
        v.setContentsMargins(10, 6, 10, 6)
        v.setSpacing(1)
        lbl_t = QLabel(title)
        lbl_t.setObjectName("KpiTitle")
        lbl_v = QLabel(initial)
        lbl_v.setStyleSheet(f"color: {value_color}; font-size: 15px; font-weight: bold;")
        lbl_sub = QLabel(sub_initial)
        lbl_sub.setStyleSheet("color: #94A3B8; font-size: 10px;")
        lbl_sub.setVisible(bool(sub_initial))
        v.addWidget(lbl_t)
        v.addWidget(lbl_v)
        v.addWidget(lbl_sub)
        grid.addWidget(card, row, col)
        return lbl_v, lbl_sub

    def _apply_stylesheet(self) -> None:
        self.setStyleSheet(
            """
            #OverlayContainer {
                background-color: rgba(11, 18, 32, 238);
                border: 1px solid rgba(100, 116, 139, 155);
                border-radius: 11px;
            }
            QWidget {
                color: #E2E8F0;
                font-family: "Malgun Gothic", "Segoe UI", sans-serif;
                font-size: 12px;
            }
            #TitleLabel {
                font-weight: bold;
                font-size: 12px;
                color: #F8FAFC;
            }
            #SubStatLabel {
                color: #94A3B8;
                font-size: 11px;
            }
            #FooterLabel {
                color: #64748B;
                font-size: 10px;
            }
            #SectionTitle {
                color: #CBD5E1;
                font-weight: bold;
                font-size: 11px;
            }
            #ControlBar {
                background-color: rgba(24, 35, 54, 225);
                border: 1px solid rgba(71, 85, 105, 135);
                border-radius: 7px;
            }
            #StartBtn {
                background-color: rgba(34, 197, 94, 230);
                border: 1px solid rgba(74, 222, 128, 210);
                color: #052E16;
                font-weight: bold;
                padding: 4px 11px;
            }
            #StartBtn:hover {
                background-color: rgba(74, 222, 128, 245);
            }
            #StartBtn:disabled {
                background-color: rgba(34, 197, 94, 60);
                border-color: rgba(74, 222, 128, 60);
                color: rgba(226, 232, 240, 115);
            }
            #PauseBtn {
                background-color: rgba(245, 158, 11, 225);
                border: 1px solid rgba(251, 191, 36, 200);
                color: #1C1917;
                font-weight: bold;
                padding: 4px 10px;
            }
            #PauseBtn:hover {
                background-color: rgba(251, 191, 36, 245);
            }
            #PauseBtn:disabled {
                background-color: rgba(245, 158, 11, 50);
                border-color: rgba(251, 191, 36, 55);
                color: rgba(226, 232, 240, 110);
            }
            #StopBtn {
                background-color: rgba(239, 68, 68, 225);
                border: 1px solid rgba(248, 113, 113, 200);
                color: #FEF2F2;
                font-weight: bold;
                padding: 4px 11px;
            }
            #StopBtn:hover {
                background-color: rgba(248, 113, 113, 245);
            }
            #StopBtn:disabled {
                background-color: rgba(239, 68, 68, 55);
                border-color: rgba(248, 113, 113, 55);
                color: rgba(226, 232, 240, 110);
            }
            #KpiTitle {
                color: #94A3B8;
                font-size: 10px;
                font-weight: bold;
            }
            QPushButton {
                background-color: rgba(51, 65, 85, 220);
                border: 1px solid rgba(100, 116, 139, 125);
                border-radius: 5px;
                padding: 3px 8px;
                color: #F1F5F9;
            }
            QPushButton:hover {
                background-color: rgba(71, 85, 105, 245);
                border-color: rgba(148, 163, 184, 180);
            }
            QPushButton:pressed {
                background-color: rgba(30, 41, 59, 245);
            }
            QPushButton:checked {
                background-color: rgba(234, 179, 8, 220);
                border-color: #FACC15;
                color: #0F172A;
                font-weight: bold;
            }
            QPushButton#SegBtn {
                background-color: rgba(30, 41, 59, 210);
                border: 1px solid rgba(71, 85, 105, 140);
                border-radius: 4px;
                padding: 2px 8px;
                color: #94A3B8;
                font-size: 11px;
            }
            QPushButton#SegBtn:hover {
                color: #F8FAFC;
                border-color: rgba(148, 163, 184, 180);
            }
            QPushButton#SegBtn:checked {
                background-color: rgba(14, 165, 233, 215);
                border-color: #38BDF8;
                color: #082F49;
                font-weight: bold;
            }
            #PrimaryBtn {
                background-color: rgba(14, 165, 233, 220);
                border: 1px solid rgba(56, 189, 248, 190);
                color: #082F49;
                font-weight: bold;
            }
            #PrimaryBtn:hover {
                background-color: rgba(56, 189, 248, 245);
            }
            #DangerBtn:hover {
                background-color: rgba(239, 68, 68, 225);
                border-color: rgba(248, 113, 113, 210);
                color: #FFFFFF;
            }
            QTabWidget::pane {
                border: 1px solid rgba(51, 65, 85, 160);
                border-radius: 7px;
                background-color: rgba(15, 23, 42, 165);
                top: -1px;
            }
            QTabBar::tab {
                background-color: rgba(24, 35, 54, 185);
                color: #94A3B8;
                padding: 6px 9px;
                margin-right: 2px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                border-bottom: 2px solid transparent;
            }
            QTabBar::tab:hover {
                color: #E2E8F0;
                background-color: rgba(36, 49, 73, 210);
            }
            QTabBar::tab:selected {
                background-color: rgba(30, 41, 59, 245);
                color: #F8FAFC;
                font-weight: bold;
                border-bottom: 2px solid #38BDF8;
            }
            QLineEdit, QPlainTextEdit {
                background-color: rgba(15, 23, 42, 230);
                border: 1px solid rgba(71, 85, 105, 165);
                border-radius: 5px;
                padding: 3px 7px;
                color: #F8FAFC;
                selection-background-color: #0284C7;
            }
            QLineEdit:focus {
                border: 1px solid #38BDF8;
            }
            QTableWidget {
                background-color: rgba(15, 23, 42, 225);
                alternate-background-color: rgba(24, 35, 54, 170);
                border: 1px solid rgba(51, 65, 85, 165);
                border-radius: 6px;
                color: #E2E8F0;
                outline: 0;
            }
            QTableWidget::item {
                padding: 2px 6px;
                border-bottom: 1px solid rgba(51, 65, 85, 75);
            }
            QTableWidget::item:selected {
                background-color: rgba(14, 165, 233, 95);
                color: #FFFFFF;
            }
            QHeaderView::section {
                background-color: rgba(24, 35, 54, 245);
                color: #94A3B8;
                font-weight: bold;
                border: none;
                border-bottom: 1px solid rgba(71, 85, 105, 180);
                padding: 4px 7px;
                font-size: 11px;
            }
            QSplitter::handle {
                background-color: rgba(71, 85, 105, 110);
                border-radius: 2px;
            }
            QSplitter::handle:vertical {
                height: 4px;
                margin: 2px 30px;
            }
            QSplitter::handle:horizontal {
                width: 4px;
                margin: 20px 2px;
            }
            QSplitter::handle:hover {
                background-color: rgba(56, 189, 248, 190);
            }
            QScrollBar:vertical {
                background: rgba(15, 23, 42, 120);
                width: 7px;
                margin: 2px 1px;
                border-radius: 3px;
            }
            QScrollBar::handle:vertical {
                background: rgba(100, 116, 139, 175);
                min-height: 22px;
                border-radius: 3px;
            }
            QScrollBar::handle:vertical:hover {
                background: rgba(148, 163, 184, 230);
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
            }
            QScrollBar:horizontal {
                background: rgba(15, 23, 42, 120);
                height: 7px;
                margin: 1px 2px;
                border-radius: 3px;
            }
            QScrollBar::handle:horizontal {
                background: rgba(100, 116, 139, 175);
                min-width: 22px;
                border-radius: 3px;
            }
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
                width: 0px;
            }
            QCheckBox {
                spacing: 5px;
                color: #CBD5E1;
            }
            QCheckBox::indicator {
                width: 14px;
                height: 14px;
                border: 1px solid #64748B;
                border-radius: 3px;
                background-color: #1E293B;
            }
            QCheckBox::indicator:checked {
                background-color: #0EA5E9;
                border-color: #38BDF8;
            }
            #MiniHudBar {
                background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 rgba(15, 23, 42, 248), stop:1 rgba(9, 14, 26, 248));
                border: 1px solid rgba(71, 85, 105, 175);
                border-top: 2px solid rgba(56, 189, 248, 200);
                border-radius: 9px;
            }
            #MiniDragGrip {
                color: #64748B;
                font-size: 12px;
                font-weight: bold;
                padding: 0px 2px;
            }
            #MiniDragGrip:hover {
                color: #94A3B8;
            }
            #MiniActionBtn {
                background-color: rgba(30, 41, 59, 225);
                border: 1px solid rgba(100, 116, 139, 130);
                border-radius: 5px;
                padding: 1px 7px;
                color: #CBD5E1;
                font-size: 11px;
            }
            #MiniActionBtn:hover {
                background-color: rgba(51, 65, 85, 245);
                border-color: rgba(148, 163, 184, 195);
                color: #F8FAFC;
            }
            #MiniActionBtn:checked {
                background-color: rgba(234, 179, 8, 225);
                border-color: #FACC15;
                color: #0F172A;
                font-weight: bold;
            }
            #MiniExpandBtn {
                background-color: rgba(14, 116, 144, 195);
                border: 1px solid rgba(56, 189, 248, 175);
                border-radius: 5px;
                padding: 1px 8px;
                color: #E0F2FE;
                font-weight: bold;
                font-size: 11px;
            }
            #MiniExpandBtn:hover {
                background-color: rgba(14, 165, 233, 235);
                color: #FFFFFF;
            }
            #MiniShoutBadge {
                background-color: rgba(180, 83, 9, 225);
                border: 1px solid rgba(251, 191, 36, 215);
                border-radius: 10px;
                padding: 1px 7px;
                color: #FEF3C7;
                font-weight: bold;
                font-size: 10.5px;
            }
            #MiniShoutBadge:hover {
                background-color: rgba(217, 119, 6, 245);
                color: #FFFFFF;
            }
            #PinnedBanner {
                background-color: rgba(6, 78, 59, 185);
                border: 1px solid rgba(52, 211, 153, 195);
                border-left: 3px solid #4ADE80;
                border-radius: 6px;
                padding: 5px 9px;
                color: #ECFDF5;
                font-weight: bold;
                font-size: 12px;
            }
            QComboBox {
                background-color: rgba(30, 41, 59, 235);
                border: 1px solid rgba(71, 85, 105, 175);
                border-radius: 5px;
                padding: 3px 7px;
                color: #F8FAFC;
            }
            QComboBox:focus {
                border: 1px solid #38BDF8;
            }
            QComboBox QAbstractItemView {
                background-color: #1E293B;
                color: #F8FAFC;
                border: 1px solid #475569;
                selection-background-color: #0284C7;
                selection-color: #FFFFFF;
            }
            QMessageBox, QInputDialog {
                background-color: #0F172A;
                color: #F1F5F9;
            }
            QMessageBox QLabel, QInputDialog QLabel {
                color: #F1F5F9;
                background-color: transparent;
            }
            QMenu {
                background-color: #1E293B;
                color: #F8FAFC;
                border: 1px solid #475569;
            }
            QMenu::item:selected {
                background-color: #0284C7;
                color: #FFFFFF;
            }
            QCalendarWidget QWidget {
                alternate-background-color: rgba(24, 35, 54, 230);
                background-color: rgba(15, 23, 42, 235);
                color: #E2E8F0;
            }
            QCalendarWidget QAbstractItemView:enabled {
                background-color: rgba(15, 23, 42, 235);
                color: #E2E8F0;
                selection-background-color: rgba(14, 165, 233, 210);
                selection-color: #FFFFFF;
                font-size: 11px;
            }
            QCalendarWidget QToolButton {
                background-color: rgba(51, 65, 85, 210);
                color: #F8FAFC;
                border-radius: 4px;
                padding: 2px 6px;
                font-weight: bold;
                font-size: 11px;
            }
            """
        )

    def _connect_signals(self) -> None:
        self._controller.frame_received.connect(self._on_frame_received)
        self._controller.event_received.connect(self._on_event_received)
        self._controller.status_changed.connect(self._on_status_changed)
        self._controller.error_occurred.connect(self._on_error_occurred)

    def _init_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        pixmap = QPixmap(32, 32)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setBrush(QColor("#38BDF8"))
        painter.setPen(QColor("#0F172A"))
        painter.drawRoundedRect(2, 2, 28, 28, 6, 6)
        painter.setPen(QColor("#0F172A"))
        painter.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, "G")
        painter.end()

        tray = QSystemTrayIcon(QIcon(pixmap), self)
        tray.setToolTip("Gersang Packet Utility")

        menu = QMenu()
        act_mini = QAction("초슬림 미니 HUD 전환 (F8)", self)
        act_mini.triggered.connect(self.toggle_mini_hud)
        act_toggle = QAction("오버레이 보이기 / 숨기기 (F9)", self)
        act_toggle.triggered.connect(self.toggle_visibility)
        act_click = QAction("클릭 투과 해제 / 전환 (F10)", self)
        act_click.triggered.connect(self.toggle_click_through)
        act_unlock_mouse = QAction("마우스 가두기 즉시 해제 (F11)", self)
        act_unlock_mouse.triggered.connect(self._emergency_unlock_mouse)
        act_reconnect = QAction("거상 자동 재연결", self)
        act_reconnect.triggered.connect(lambda: self._connect_to_gersang(silent=False))
        act_demo = QAction("데모 모드로 UI 테스트", self)
        act_demo.triggered.connect(self._toggle_mock_demo)
        act_settings = QAction("설정 열기", self)
        act_settings.triggered.connect(self._open_settings)
        act_export = QAction("저장 데이터 내보내기 (백업)", self)
        act_export.triggered.connect(self._export_user_data_dialog)
        act_import = QAction("저장 데이터 가져오기 (복원)", self)
        act_import.triggered.connect(self._import_user_data_dialog)
        act_quit = QAction("종료", self)
        act_quit.triggered.connect(self.close)

        menu.addAction(act_mini)
        menu.addAction(act_toggle)
        menu.addAction(act_click)
        menu.addAction(act_unlock_mouse)
        menu.addSeparator()
        menu.addAction(act_reconnect)
        menu.addAction(act_demo)
        menu.addAction(act_settings)
        menu.addAction(act_export)
        menu.addAction(act_import)
        menu.addSeparator()
        menu.addAction(act_quit)

        tray.setContextMenu(menu)
        tray.activated.connect(
            lambda reason: self.toggle_visibility()
            if reason == QSystemTrayIcon.ActivationReason.DoubleClick
            else None
        )
        tray.show()
        self._tray_icon = tray

    def _register_global_hotkeys(self) -> None:
        if sys.platform != "win32":
            return
        app = QApplication.instance()
        if app is None:
            return
        try:
            user32 = ctypes.windll.user32
            user32.RegisterHotKey(None, _HOTKEY_ID_MINI_HUD, 0, _VK_F8)
            user32.RegisterHotKey(None, _HOTKEY_ID_VISIBLE, 0, _VK_F9)
            user32.RegisterHotKey(None, _HOTKEY_ID_CLICK_THROUGH, 0, _VK_F10)
            user32.RegisterHotKey(None, _HOTKEY_ID_UNLOCK_MOUSE, 0, _VK_F11)
            self._hotkey_filter = _WinHotkeyFilter(
                self.toggle_mini_hud,
                self.toggle_visibility,
                self.toggle_click_through,
                self._emergency_unlock_mouse,
            )
            app.installNativeEventFilter(self._hotkey_filter)
        except Exception as exc:
            logger.warning("Global hotkey registration failed: %s", exc)

    def _unregister_global_hotkeys(self) -> None:
        if sys.platform != "win32":
            return
        app = QApplication.instance()
        if app is not None and self._hotkey_filter is not None:
            app.removeNativeEventFilter(self._hotkey_filter)
            self._hotkey_filter = None
        try:
            user32 = ctypes.windll.user32
            user32.UnregisterHotKey(None, _HOTKEY_ID_MINI_HUD)
            user32.UnregisterHotKey(None, _HOTKEY_ID_VISIBLE)
            user32.UnregisterHotKey(None, _HOTKEY_ID_CLICK_THROUGH)
            user32.UnregisterHotKey(None, _HOTKEY_ID_UNLOCK_MOUSE)
        except Exception:
            pass

    # --- Window Dragging, Edge Resizing & Double-Click Expand ---
    def _is_on_mini_right_edge(self, pos: QPoint | Any) -> bool:
        if not self._mini_hud_mode:
            return False
        return float(pos.x()) >= max(0.0, float(self.width() - 8))

    def mousePressEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            if self._mini_hud_mode and self._is_on_mini_right_edge(event.position()):
                self._mini_resizing = True
                self._mini_resize_start_x = int(event.globalPosition().toPoint().x())
                self._mini_resize_start_w = self.width()
                event.accept()
                return
            if self._mini_hud_mode or event.position().y() <= 40:
                self._drag_offset = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
                event.accept()
                return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: Any) -> None:
        if self._mini_resizing and event.buttons() & Qt.MouseButton.LeftButton:
            dx = int(event.globalPosition().toPoint().x()) - self._mini_resize_start_x
            new_w = max(220, min(1100, self._mini_resize_start_w + dx))
            if new_w != self.width():
                self._config.overlay.mini_width = new_w
                self.resize(new_w, self.height())
            event.accept()
            return
        if self._drag_offset is not None and event.buttons() & Qt.MouseButton.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_offset)
            event.accept()
            return
        if self._mini_hud_mode:
            if self._is_on_mini_right_edge(event.position()):
                self.setCursor(Qt.CursorShape.SizeHorCursor)
            else:
                self.unsetCursor()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: Any) -> None:
        if self._mini_resizing:
            self._mini_resizing = False
            self._config.overlay.mini_width = max(220, min(1100, self.width()))
            try:
                save_app_config(self._config, self._config_path)
            except Exception:
                pass
        if self._drag_offset is not None and self._mini_hud_mode:
            self._config.overlay.mini_x = self.x()
            self._config.overlay.mini_y = self.y()
        self._drag_offset = None
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._mini_hud_mode:
            if not self._is_on_mini_right_edge(event.position()):
                self.set_mini_hud_mode(False)
                event.accept()
                return
        super().mouseDoubleClickEvent(event)

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        if self._mini_hud_mode and not self._in_mini_layout_sync:
            new_w = event.size().width()
            self._apply_mini_responsive_layout(new_w)
            self._sync_mini_hud_height(new_w)

    # --- Overlay Visibility, Mini HUD & Click-Through ---
    def toggle_mini_hud(self) -> None:
        self.set_mini_hud_mode(not self._mini_hud_mode)

    def _clamp_mini_position(self, x: int, y: int, width: int, height: int) -> tuple[int, int]:
        screen = QApplication.primaryScreen()
        if screen is None:
            return x, y
        avail = screen.availableVirtualGeometry()
        if avail.width() <= 0 or avail.height() <= 0:
            return x, y
        min_x = avail.left()
        min_y = avail.top()
        max_x = max(min_x, avail.right() - max(120, min(width, avail.width())))
        max_y = max(min_y, avail.bottom() - max(40, min(height, avail.height())))
        return max(min_x, min(max_x, x)), max(min_y, min(max_y, y))

    def set_mini_hud_mode(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled == self._mini_hud_mode:
            return
        self._mini_hud_mode = enabled
        self._config.overlay.mini_hud_mode = enabled

        if enabled:
            self._normal_geometry = self.geometry()
            self._title_bar_widget.setVisible(False)
            self._tabs.setVisible(False)
            self._footer_widget.setVisible(False)
            self._container_layout.setContentsMargins(4, 3, 4, 3)
            self._mini_hud_bar.setVisible(True)
            self.setMouseTracking(True)
            self._mini_hud_bar.setMouseTracking(True)
            self.setMinimumSize(220, 40)
            self.setMaximumHeight(280)
            self._update_mini_hud_accent()
            self._update_mini_shout_badge()
            self._refresh_analytics_views()
            self._adjust_mini_hud_width()
            ov = self._config.overlay
            if ov.mini_x is not None and ov.mini_y is not None:
                cx, cy = self._clamp_mini_position(ov.mini_x, ov.mini_y, self.width(), self.height())
                self.move(cx, cy)
        else:
            # Persist preferred mini HUD position before expanding
            self._config.overlay.mini_x = self.x()
            self._config.overlay.mini_y = self.y()
            self._mini_hud_bar.setVisible(False)
            self._container_layout.setContentsMargins(9, 6, 9, 6)
            self._title_bar_widget.setVisible(True)
            self._tabs.setVisible(True)
            self._footer_widget.setVisible(True)
            self.setMouseTracking(False)
            self.unsetCursor()
            self.setMaximumHeight(16777215)
            self.setMinimumSize(460, 340)
            if self._normal_geometry is not None:
                self.setGeometry(self._normal_geometry)
            else:
                ov = self._config.overlay
                self.resize(ov.width, ov.height)

    def _determine_mini_tier(self, width: int) -> str:
        mode = (self._config.overlay.mini_layout_mode or "auto").lower()
        if mode == "compact":
            return "narrow"
        if mode == "horizontal" and width >= 340:
            return "wide" if width >= 520 else "medium"
        if width < 340:
            return "narrow"
        if width < 520:
            return "medium"
        return "wide"

    def _set_mini_stacked_layout(self, stacked: bool) -> None:
        if stacked == self._mini_stacked:
            return
        self._mini_stacked = stacked
        if stacked:
            # Move chips host & size grip into bottom row; add stretch on top row
            self._mini_top_row.removeWidget(self._mini_chips_host)
            self._mini_top_row.removeWidget(self._mini_size_grip)
            # Insert expanding spacer between state label and controls
            self._mini_top_row.insertStretch(3, 1)
            self._mini_bottom_row.addWidget(self._mini_chips_host, 1)
            self._mini_bottom_row.addWidget(self._mini_size_grip, 0, Qt.AlignmentFlag.AlignBottom)
            self._mini_state_label.setVisible(True)
        else:
            # Remove stretch spacer from top row (index 3)
            item = self._mini_top_row.itemAt(3)
            if item is not None and item.spacerItem() is not None:
                self._mini_top_row.takeAt(3)
            self._mini_bottom_row.removeWidget(self._mini_chips_host)
            self._mini_bottom_row.removeWidget(self._mini_size_grip)
            # Restore inline chips host before controls, size grip at end
            ctrl_idx = self._mini_top_row.indexOf(self._mini_controls_host)
            insert_idx = ctrl_idx if ctrl_idx >= 0 else self._mini_top_row.count()
            self._mini_top_row.insertWidget(insert_idx, self._mini_chips_host, 1)
            self._mini_top_row.addWidget(self._mini_size_grip, 0, Qt.AlignmentFlag.AlignBottom)
            self._mini_state_label.setVisible(False)

    def _apply_mini_responsive_layout(self, width: int) -> None:
        """Adapt Mini HUD layout, button density, and chip spacing to window width."""
        tier = self._determine_mini_tier(width)
        tier_changed = tier != self._mini_responsive_tier
        self._mini_responsive_tier = tier

        stacked = tier == "narrow"
        self._set_mini_stacked_layout(stacked)

        if tier == "wide":
            self._mini_chips_layout.setHorizontalSpacing(5)
            self._mini_chips_layout.setVerticalSpacing(4)
            self._btn_mini_click_through.setText("투과")
            self._btn_mini_settings.setText("설정")
            self._btn_expand_hud.setText("펼치기")
            self._btn_mini_click_through.setMinimumWidth(0)
            self._btn_mini_settings.setMinimumWidth(0)
            self._btn_expand_hud.setMinimumWidth(0)
            self._btn_mini_click_through.setMaximumWidth(16777215)
            self._btn_mini_settings.setMaximumWidth(16777215)
            self._btn_expand_hud.setMaximumWidth(16777215)
            self._btn_mini_click_through.adjustSize()
            self._btn_mini_settings.adjustSize()
            self._btn_expand_hud.adjustSize()
        else:
            self._mini_chips_layout.setHorizontalSpacing(4)
            self._mini_chips_layout.setVerticalSpacing(3)
            self._btn_mini_click_through.setText("👁")
            self._btn_mini_settings.setText("⚙")
            self._btn_expand_hud.setText("⤢")
            self._btn_mini_click_through.setFixedWidth(25)
            self._btn_mini_settings.setFixedWidth(25)
            self._btn_expand_hud.setFixedWidth(26)

        if tier_changed:
            # Force chip pill font/padding refresh on density tier transition without re-triggering auto-width
            prev_sync = self._in_mini_layout_sync
            self._in_mini_layout_sync = True
            try:
                self._last_mini_chip_sig = ()
                self._refresh_analytics_views()
            finally:
                self._in_mini_layout_sync = prev_sync

    def _sync_mini_hud_height(self, target_width: int | None = None) -> None:
        """Auto-size Mini HUD height to fit wrapped FlowLayout rows without clipping."""
        if not self._mini_hud_mode or self._in_mini_layout_sync:
            return
        self._in_mini_layout_sync = True
        try:
            win_w = max(220, int(target_width if target_width is not None else self.width()))
            # Outer container margins (4+4=8) + mini_bar margins (8+6=14) + borders (~2) = 24
            h_chrome = 24
            v_chrome = 18  # container top/bottom (6) + bar top/bottom (10) + border (2)

            if self._mini_stacked:
                chips_avail_w = max(140, win_w - h_chrome - 18)
                chips_h = max(22, self._mini_chips_layout.heightForWidth(chips_avail_w))
                header_h = 26
                target_h = max(68, min(280, header_h + 4 + chips_h + v_chrome + 2))
            else:
                left_w = (
                    self._mini_drag_grip.sizeHint().width()
                    + self._mini_dot.sizeHint().width()
                    + 15
                )
                ctrl_w = self._mini_controls_host.sizeHint().width() + 22
                chips_avail_w = max(90, win_w - h_chrome - left_w - ctrl_w)
                chips_h = max(24, self._mini_chips_layout.heightForWidth(chips_avail_w))
                target_h = max(44, min(260, chips_h + v_chrome + 4))

            self.setMinimumHeight(40)
            self.setMaximumHeight(280)
            if abs(self.height() - target_h) > 1 or self.width() != win_w:
                self.resize(win_w, target_h)
        finally:
            self._in_mini_layout_sync = False

    def _adjust_mini_hud_width(self, *, force_auto: bool = False) -> None:
        """Fit Mini HUD width smoothly to active chips (or respect user's manual width)."""
        if not self._mini_hud_mode:
            return
        ov = self._config.overlay
        if not force_auto and ov.mini_width > 0:
            target_w = max(220, min(1100, ov.mini_width))
        elif ov.mini_layout_mode == "compact":
            target_w = 280
        else:
            screen = QApplication.primaryScreen()
            avail_w = screen.availableGeometry().width() if screen is not None else 1280
            max_auto_w = max(520, min(980, avail_w - 48))

            # Estimate single-row natural width for wide mode
            chips_w = self._mini_chips_layout.sizeHint().width()
            controls_w = max(210, self._mini_controls_host.sizeHint().width())
            natural_w = chips_w + controls_w + 68
            target_w = max(420, min(max_auto_w, natural_w))

        self._apply_mini_responsive_layout(target_w)
        self._sync_mini_hud_height(target_w)

    def _update_mini_hud_accent(self) -> None:
        """Color-code Mini HUD top accent line & compact state label by live hunting state."""
        state = self._analytics.session_state
        afk_paused = self._analytics.is_afk_paused
        if state == "running" and afk_paused:
            accent = "#FB923C"
            txt = "자리비움"
        elif state == "running":
            accent = "#22C55E"
            txt = "측정 중"
        elif state == "paused":
            accent = "#FBBF24"
            txt = "일시정지"
        elif state == "finished":
            accent = "#38BDF8"
            txt = "종료됨"
        else:
            accent = "rgba(56, 189, 248, 175)"
            txt = "대기 중"

        self._mini_hud_bar.setStyleSheet(
            "#MiniHudBar {"
            "  background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, "
            "      stop:0 rgba(15, 23, 42, 248), stop:1 rgba(9, 14, 26, 248));"
            "  border: 1px solid rgba(71, 85, 105, 175);"
            f"  border-top: 2px solid {accent};"
            "  border-radius: 9px;"
            "}"
        )
        txt_color = accent if accent.startswith("#") else "#94A3B8"
        self._mini_state_label.setText(txt)
        self._mini_state_label.setStyleSheet(
            f"color: {txt_color}; font-size: 10.5px; font-weight: bold;"
        )

    def _update_mini_shout_badge(self) -> None:
        count = self._unread_shout_alerts
        if count > 0:
            self._btn_mini_shout_badge.setText(f"📢 {count}")
            self._btn_mini_shout_badge.setVisible(True)
        else:
            self._btn_mini_shout_badge.setVisible(False)
        if self._mini_hud_mode:
            self._sync_mini_hud_height()

    def _jump_to_shout_tab_from_mini(self) -> None:
        if self._mini_hud_mode:
            self.set_mini_hud_mode(False)
        self._tabs.setCurrentIndex(self._shout_tab_index)
        self._update_mini_shout_badge()

    def _toggle_mini_field_quick(self, key: str, checked: bool) -> None:
        fields = list(self._config.overlay.mini_hud_fields)
        if checked and key not in fields:
            # Keep canonical ordering from MINI_HUD_FIELD_OPTIONS
            order = [k for k, _ in MINI_HUD_FIELD_OPTIONS]
            fields.append(key)
            fields.sort(key=lambda k: order.index(k) if k in order else 999)
        elif not checked and key in fields:
            if len(fields) <= 1:
                return  # Always keep at least 1 metric visible
            fields.remove(key)
        self._config.overlay.mini_hud_fields = fields
        self._last_mini_chip_sig = ()
        try:
            save_app_config(self._config, self._config_path)
        except Exception:
            pass
        self._refresh_analytics_views()
        if self._mini_hud_mode:
            self._adjust_mini_hud_width()

    def _apply_mini_preset(self, mode: str, width: int) -> None:
        self._config.overlay.mini_layout_mode = mode
        self._config.overlay.mini_width = width
        try:
            save_app_config(self._config, self._config_path)
        except Exception:
            pass
        if self._mini_hud_mode:
            self._adjust_mini_hud_width(force_auto=(width == 0))

    def _set_quick_opacity(self, opacity: float) -> None:
        clamped = max(0.35, min(1.0, float(opacity)))
        self._config.overlay.opacity = clamped
        self.setWindowOpacity(clamped)
        try:
            save_app_config(self._config, self._config_path)
        except Exception:
            pass

    def _open_mini_hud_context_menu(self, pos: QPoint) -> None:
        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background-color: #0F172A; color: #F1F5F9; border: 1px solid #475569; padding: 4px 0; }"
            "QMenu::item { padding: 5px 16px; }"
            "QMenu::item:selected { background-color: #0284C7; color: #FFFFFF; }"
            "QMenu::separator { height: 1px; background: #334155; margin: 4px 8px; }"
        )

        # 1) Quick field toggles submenu
        fields_menu = menu.addMenu("표시 항목 빠른 선택")
        active_fields = set(self._config.overlay.mini_hud_fields)
        for key, label in MINI_HUD_FIELD_OPTIONS:
            act = QAction(label, fields_menu)
            act.setCheckable(True)
            act.setChecked(key in active_fields)
            act.triggered.connect(lambda chk, k=key: self._toggle_mini_field_quick(k, chk))
            fields_menu.addAction(act)

        # 2) Responsive layout & width presets submenu
        layout_menu = menu.addMenu("레이아웃 / 너비 프리셋")
        presets = [
            ("자동 맞춤 너비 (추천)", "auto", 0),
            ("넓은 1줄 바 (720px)", "horizontal", 720),
            ("중간 2줄형 (440px)", "auto", 440),
            ("컴팩트 코너 카드 (275px)", "compact", 275),
        ]
        cur_w = self._config.overlay.mini_width
        cur_m = self._config.overlay.mini_layout_mode
        for title, mode, preset_w in presets:
            act = QAction(title, layout_menu)
            act.setCheckable(True)
            act.setChecked(cur_m == mode and cur_w == preset_w)
            act.triggered.connect(lambda _chk, m=mode, w=preset_w: self._apply_mini_preset(m, w))
            layout_menu.addAction(act)

        # 3) Opacity quick selector
        opacity_menu = menu.addMenu("창 투명도")
        cur_pct = int(round(self._config.overlay.opacity * 100))
        for pct in (60, 75, 85, 92, 100):
            act = QAction(f"{pct}%", opacity_menu)
            act.setCheckable(True)
            act.setChecked(abs(cur_pct - pct) <= 3)
            act.triggered.connect(lambda _chk, p=pct: self._set_quick_opacity(p / 100.0))
            opacity_menu.addAction(act)

        menu.addSeparator()

        act_ct = QAction("클릭 투과 전환 (F10)", menu)
        act_ct.setCheckable(True)
        act_ct.setChecked(self._click_through)
        act_ct.triggered.connect(lambda chk: self.set_click_through(chk))
        menu.addAction(act_ct)

        act_reset_pos = QAction("미니창 위치 · 너비 초기화", menu)
        act_reset_pos.triggered.connect(self._reset_mini_hud_geometry)
        menu.addAction(act_reset_pos)

        act_settings = QAction("상세 설정 열기...", menu)
        act_settings.triggered.connect(self._open_settings)
        menu.addAction(act_settings)

        act_expand = QAction("전체 오버레이 펼치기 (F8)", menu)
        act_expand.triggered.connect(lambda: self.set_mini_hud_mode(False))
        menu.addAction(act_expand)

        menu.exec(self._mini_hud_bar.mapToGlobal(pos))

    def _reset_mini_hud_geometry(self) -> None:
        self._config.overlay.mini_x = None
        self._config.overlay.mini_y = None
        self._config.overlay.mini_width = 0
        self._config.overlay.mini_layout_mode = "auto"
        try:
            save_app_config(self._config, self._config_path)
        except Exception:
            pass
        if self._mini_hud_mode:
            self._adjust_mini_hud_width(force_auto=True)
            self.move(80, 40)

    def toggle_visibility(self) -> None:
        if self.isVisible():
            self._manual_hidden = True
            self._auto_hidden = False
            self.hide()
        else:
            self._manual_hidden = False
            self._auto_hidden = False
            self.show()
            self.raise_()

    def toggle_click_through(self) -> None:
        self.set_click_through(not self._click_through)

    def _on_click_through_btn(self, checked: bool) -> None:
        self.set_click_through(checked)

    def set_click_through(self, enabled: bool) -> None:
        self._click_through = enabled
        self._btn_click_through.blockSignals(True)
        self._btn_click_through.setChecked(enabled)
        self._btn_click_through.blockSignals(False)
        self._btn_mini_click_through.blockSignals(True)
        self._btn_mini_click_through.setChecked(enabled)
        self._btn_mini_click_through.blockSignals(False)
        self._config.overlay.click_through = enabled

        if sys.platform == "win32":
            _set_win32_click_through(int(self.winId()), enabled)
        else:
            self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, enabled)

        if enabled and self._tray_icon is not None:
            self._tray_icon.showMessage(
                "클릭 투과 활성화",
                "마우스 클릭이 게임 창으로 전달됩니다. 해제하려면 F10을 누르세요.",
                QSystemTrayIcon.MessageIcon.Information,
                2500,
            )

    # --- Actions & Automatic Gersang Connection ---
    def _detect_and_prepare_gersang_config(self) -> bool:
        """Auto-detect running Gersang.exe server IP internally; fallback to saved IP."""
        proc_query = self._config.capture.target_process.strip() or "Gersang"
        detected = None
        try:
            detected = suggest_target_endpoint(proc_query)
        except Exception as exc:
            logger.debug("Auto-detect process skipped: %s", exc)

        if detected is not None:
            self._config.capture.target_ip = detected.remote_ip
            self._config.capture.target_port = None  # Capture both port 4011 & 8000
            self._config.capture.protocol = "tcp"
            self._config.capture.parser = "gersang"
            self._config.capture.bpf_filter = ""
            self._config.reassembler.mode = "length"
            self._mouse_clip.set_target_process(detected.process_name)
            return True

        # Fallback: use previously detected/saved IP if present
        if self._config.capture.target_ip.strip():
            self._config.capture.target_port = None
            self._config.capture.protocol = "tcp"
            self._config.capture.parser = "gersang"
            self._config.reassembler.mode = "length"
            return True
        return False

    def _try_auto_connect_on_launch(self) -> None:
        """Silently connect to running Gersang on startup so shout alerts & market work immediately."""
        if self._controller.is_active:
            return
        if sys.platform == "win32" and (not check_npcap_installed() or not is_windows_admin()):
            return
        self._connect_to_gersang(silent=True)

    def _connect_to_gersang(self, *, silent: bool = False) -> bool:
        if sys.platform == "win32" and not check_npcap_installed():
            if not silent:
                QMessageBox.warning(
                    self,
                    "Npcap 설치 필요",
                    "실시간 패킷 수집을 위해 Npcap(WinPcap 호환 모드)이 필요합니다.\n"
                    "https://npcap.com/ 에서 설치한 뒤 다시 실행해 주세요.",
                )
            return False

        if sys.platform == "win32" and not is_windows_admin():
            if not silent:
                reply = QMessageBox.question(
                    self,
                    "관리자 권한 필요",
                    "실시간 거상 데이터 수집에는 관리자 권한이 필요합니다.\n"
                    "지금 관리자 권한으로 프로그램을 다시 실행할까요?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if reply == QMessageBox.StandardButton.Yes:
                    self._relaunch_as_admin()
            return False

        if not self._detect_and_prepare_gersang_config():
            if not silent:
                QMessageBox.information(
                    self,
                    "거상 실행 확인 필요",
                    "실행 중인 거상(Gersang.exe) 서버 연결을 찾지 못했습니다.\n"
                    "거상에 접속한 상태에서 다시 [▶ 사냥 시작]을 눌러 주세요.",
                )
            return False

        if self._controller.start_live_capture(self._config):
            self._connected_server_ip = self._config.capture.target_ip.strip()
            return True
        return False

    def _check_auto_reconnect(self) -> None:
        """Background 5s watchdog: auto-reconnect on server/channel transfer or Gersang launch."""
        if not self._config.overlay.auto_reconnect_enabled:
            return
        if self._controller.mode in ("demo", "replay"):
            return
        if sys.platform == "win32" and (not check_npcap_installed() or not is_windows_admin()):
            return

        proc_query = self._config.capture.target_process.strip() or "Gersang"
        try:
            detected = suggest_target_endpoint(proc_query)
        except Exception:
            return
        if detected is None:
            return

        new_ip = detected.remote_ip.strip()
        if not new_ip:
            return

        # Reconnect if idle (game just started) OR if server IP changed (channel/server transfer)
        if not self._controller.is_active or (
            self._controller.mode == "live" and new_ip != self._connected_server_ip
        ):
            logger.info(
                "Auto-reconnecting Gersang capture: %s -> %s (%s)",
                self._connected_server_ip or "idle",
                new_ip,
                detected.process_name,
            )
            self._config.capture.target_ip = new_ip
            self._mouse_clip.set_target_process(detected.process_name)
            self._connect_to_gersang(silent=True)

    def _relaunch_as_admin(self) -> None:
        if sys.platform != "win32":
            return
        script = str(Path(__file__).resolve().parent.parent / "main.py")
        params = subprocess.list2cmdline([script, "--gui"])
        ret = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            params,
            os.getcwd(),
            1,
        )
        if ret > 32:
            self.close()

    def _toggle_mock_demo(self) -> None:
        if self._controller.mode == "demo":
            self._controller.stop()
            self._analytics.stop_hunting()
            self._sync_hunt_buttons()
            return
        self._analytics.start_hunting()
        self._controller.start_mock_demo(self._config)
        self._sync_hunt_buttons()

    def _on_hunt_start(self) -> None:
        """Start a new hunting session (or resume paused session) without duplicating prior saves."""
        if not self._controller.is_active:
            if not self._connect_to_gersang(silent=False):
                return

        started_new = self._analytics.start_hunting()
        if started_new:
            self._saved_session_db_id = None
            self._saved_session_uid = ""
        self._sync_hunt_buttons()
        self._refresh_analytics_views()

    def _on_hunt_pause(self) -> None:
        """Manually pause timer and accumulation without finalizing or saving to history DB."""
        if self._analytics.pause_hunting():
            self._sync_hunt_buttons()
            self._refresh_analytics_views()
            self._refresh_history_views()

    def _on_hunt_stop(self) -> None:
        """Finalize hunting session and save ONCE to history DB (strictly idempotent)."""
        transitioned = self._analytics.stop_hunting()
        if transitioned:
            self._save_current_hunting_session(force_update=False)
        self._sync_hunt_buttons()
        self._refresh_analytics_views()

    def _sync_finalized_session_after_reprice(self) -> None:
        """If the user adjusts item prices right after finishing, update that saved DB row in-place."""
        if self._analytics.session_state == "finished" and self._saved_session_db_id is not None:
            self._save_current_hunting_session(force_update=True)

    def _save_current_hunting_session(self, *, force_update: bool = False) -> int | None:
        """Persist the current hunting session idempotently via session_uid UPSERT."""
        snap = self._analytics.snapshot()
        uid = snap.session_uid
        if (
            not force_update
            and self._saved_session_db_id is not None
            and uid
            and uid == self._saved_session_uid
        ):
            return self._saved_session_db_id

        has_data = (
            snap.elapsed_sec >= 1.0
            and (snap.battle_count > 0 or snap.total_exp > 0 or snap.total_revenue > 0 or snap.kill_count > 0)
        )
        if not has_data:
            return None

        now_ts = time.time()
        started_at = snap.session_started_at or (now_ts - snap.elapsed_sec)
        ground = self._ground_edit.text().strip()
        if not ground:
            if snap.field_map is not None and snap.field_map.map_id > 0:
                ground = self._gersang_dict.get("maps", {}).get(
                    str(snap.field_map.map_id), f"맵 #{snap.field_map.map_id}"
                )
            else:
                ground = "미지정 사냥터"

        unit_payload = [
            {
                "unit_name": u.unit_name,
                "total_exp": u.total_exp,
                "last_gain": u.last_gain,
            }
            for u in snap.unit_exp
        ]
        drop_payload = [
            {
                "item_id": d.item_id,
                "item_name": d.item_name,
                "count": d.count,
                "unit_price": d.unit_price,
                "total_value": d.total_value,
                "price_source": d.price_source,
            }
            for d in snap.drops
        ]

        existing_id = self._saved_session_db_id if (uid and uid == self._saved_session_uid) else None
        session_id = self._db.save_hunting_session(
            started_at=started_at,
            ended_at=now_ts,
            hunting_ground=ground,
            elapsed_sec=snap.elapsed_sec,
            battle_count=snap.battle_count,
            kill_count=snap.kill_count,
            total_exp=snap.total_exp,
            exp_per_hour=snap.exp_per_hour,
            total_gold=snap.total_gold,
            total_drop_value=snap.total_drop_value,
            total_revenue=snap.total_revenue,
            revenue_per_hour=snap.revenue_per_hour,
            unit_exp=unit_payload,
            drops=drop_payload,
            session_id=existing_id,
            session_uid=uid,
        )
        self._saved_session_db_id = session_id
        self._saved_session_uid = uid
        self._refresh_history_views()
        return session_id

    def _on_mini_hunt_toggle(self) -> None:
        """1-click Start / Pause / Resume from Mini HUD mode (never duplicates records)."""
        if self._analytics.session_state == "running":
            self._on_hunt_pause()
        else:
            self._on_hunt_start()

    def _sync_hunt_buttons(self) -> None:
        state = self._analytics.session_state
        afk_paused = self._analytics.is_afk_paused

        # Full overlay control bar buttons
        if state == "running":
            self._btn_hunt_start.setText("▶ 사냥 중")
            self._btn_hunt_start.setEnabled(False)
            self._btn_hunt_pause.setEnabled(True)
            self._btn_hunt_stop.setEnabled(True)
        elif state == "paused":
            self._btn_hunt_start.setText("▶ 이어하기")
            self._btn_hunt_start.setEnabled(True)
            self._btn_hunt_pause.setEnabled(False)
            self._btn_hunt_stop.setEnabled(True)
        elif state == "finished":
            self._btn_hunt_start.setText("▶ 새 사냥 시작")
            self._btn_hunt_start.setEnabled(True)
            self._btn_hunt_pause.setEnabled(False)
            self._btn_hunt_stop.setEnabled(False)
        else:  # idle
            self._btn_hunt_start.setText("▶ 사냥 시작")
            self._btn_hunt_start.setEnabled(True)
            self._btn_hunt_pause.setEnabled(False)
            self._btn_hunt_stop.setEnabled(False)

        # Mini HUD quick buttons
        if state == "running":
            self._btn_mini_hunt_toggle.setText("⏸")
            self._btn_mini_hunt_toggle.setObjectName("PauseBtn")
            self._btn_mini_hunt_toggle.setToolTip("사냥 일시정지 (기록은 저장되지 않음)")
            self._btn_mini_hunt_stop.setEnabled(True)
        elif state == "paused":
            self._btn_mini_hunt_toggle.setText("▶")
            self._btn_mini_hunt_toggle.setObjectName("StartBtn")
            self._btn_mini_hunt_toggle.setToolTip("일시정지된 사냥 이어하기")
            self._btn_mini_hunt_stop.setEnabled(True)
        elif state == "finished":
            self._btn_mini_hunt_toggle.setText("▶")
            self._btn_mini_hunt_toggle.setObjectName("StartBtn")
            self._btn_mini_hunt_toggle.setToolTip("새 사냥 시작 (기존 기록 저장 완료 · 0부터 새로 시작)")
            self._btn_mini_hunt_stop.setEnabled(False)
        else:
            self._btn_mini_hunt_toggle.setText("▶")
            self._btn_mini_hunt_toggle.setObjectName("StartBtn")
            self._btn_mini_hunt_toggle.setToolTip("사냥 측정 시작")
            self._btn_mini_hunt_stop.setEnabled(False)
        self._btn_mini_hunt_toggle.style().unpolish(self._btn_mini_hunt_toggle)
        self._btn_mini_hunt_toggle.style().polish(self._btn_mini_hunt_toggle)

        # Live status badge
        if state == "running" and afk_paused:
            self._lbl_live_badge.setText("● 자리비움 일시정지")
            self._lbl_live_badge.setStyleSheet("color: #FB923C; font-weight: bold;")
        elif state == "running":
            self._lbl_live_badge.setText("● 실시간 측정 중")
            self._lbl_live_badge.setStyleSheet("color: #4ADE80; font-weight: bold;")
        elif state == "paused":
            self._lbl_live_badge.setText("● 일시정지 (이어하기 가능)")
            self._lbl_live_badge.setStyleSheet("color: #FBBF24; font-weight: bold;")
        elif state == "finished":
            saved_tag = " · 기록 1회 저장됨" if self._saved_session_db_id is not None else " · 저장할 전투 없음"
            self._lbl_live_badge.setText(f"● 종료 완료{saved_tag}")
            self._lbl_live_badge.setStyleSheet("color: #38BDF8; font-weight: bold;")
        else:
            auto_hint = " (전투 시 자동시작)" if self._config.overlay.auto_start_hunting else ""
            self._lbl_live_badge.setText(f"● 대기 중{auto_hint}")
            self._lbl_live_badge.setStyleSheet("color: #94A3B8; font-weight: bold;")

        self._update_mini_hud_accent()

    def _get_observed_min_market_price(self, item_id: int) -> int:
        """Return lowest observed Yuk-ui-jeon listing price for `item_id` (live memory or DB)."""
        if item_id <= 0:
            return 0
        mkt_tracker = self._analytics.get_market_price_by_item_id(item_id)
        if mkt_tracker is not None and mkt_tracker.last_action != "shop":
            live_min = mkt_tracker.min_price if mkt_tracker.min_price > 0 else mkt_tracker.latest_price
            if live_min > 0:
                return live_min
        return self._db.get_min_price_by_item_id(item_id)

    def _edit_selected_drop_price(self) -> None:
        row = self._drop_table.currentRow()
        if row < 0:
            QMessageBox.information(
                self,
                "아이템 미선택",
                "획득 아이템 표에서 가격을 설정할 아이템을 먼저 선택(또는 더블클릭)해 주세요.",
            )
            return
        first = self._drop_table.item(row, 0)
        if first is None:
            return
        item_id = int(first.data(Qt.ItemDataRole.UserRole) or 0)
        if item_id <= 0:
            QMessageBox.information(self, "항목 정보 부족", "아이템 코드가 없는 항목입니다.")
            return

        observed_mkt = self._get_observed_min_market_price(item_id)
        cur_shop = self._price_book.get_shop_price(item_id)

        dlg = ItemPriceDialog(
            item_id=item_id,
            price_book=self._price_book,
            current_name=first.text(),
            observed_market_price=observed_mkt,
            prefer_market_mode=(observed_mkt > 0 or cur_shop > 0),
            parent=self,
        )
        if dlg.exec() == ItemPriceDialog.DialogCode.Accepted:
            self._analytics.reprice_all_from_book(self._price_book)
            self._sync_finalized_session_after_reprice()
            self._refresh_analytics_views()

    def _revert_selected_drop_to_shop(self) -> None:
        row = self._drop_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "아이템 미선택", "상재가로 되돌릴 아이템을 선택해 주세요.")
            return
        first = self._drop_table.item(row, 0)
        if first is None:
            return
        item_id = int(first.data(Qt.ItemDataRole.UserRole) or 0)
        if item_id <= 0:
            return
        self._price_book.set_shop_mode(item_id, shop_price_override=0)
        self._analytics.reprice_all_from_book(self._price_book)
        self._sync_finalized_session_after_reprice()
        self._refresh_analytics_views()

    def _apply_selected_market_item_price(self) -> None:
        row = self._market_table.currentRow()
        if row < 0:
            QMessageBox.information(
                self,
                "시세 항목 미선택",
                "육의전에서 검색해 표에 뜬 아이템 한 줄을 먼저 선택(또는 더블클릭)해 주세요.",
            )
            return
        first = self._market_table.item(row, 0)
        if first is None:
            return
        data = first.data(Qt.ItemDataRole.UserRole)
        if not isinstance(data, tuple) or len(data) != 2:
            return
        item_id, observed_price = int(data[0]), int(data[1])
        if item_id <= 0:
            QMessageBox.information(
                self,
                "아이템 코드 없음",
                "사통팔달 채팅 항목에는 아이템 코드가 없어 육의전 매물(0x321F)에서 선택해 주세요.",
            )
            return

        dlg = ItemPriceDialog(
            item_id=item_id,
            price_book=self._price_book,
            current_name=first.text(),
            observed_market_price=observed_price,
            prefer_market_mode=True,
            parent=self,
        )
        if dlg.exec() == ItemPriceDialog.DialogCode.Accepted:
            self._analytics.reprice_all_from_book(self._price_book)
            self._sync_finalized_session_after_reprice()
            self._refresh_analytics_views()
            QMessageBox.information(
                self,
                "육의전가 적용 완료",
                f"{dlg.result_name} (ITEM#{item_id})의 단가가\n"
                f"{'육의전가' if dlg.result_mode == 'market' else '상재가'} "
                f"{dlg.result_price:,} 냥으로 설정되어 사냥 수익에 즉시 반영되었습니다.",
            )

    def _format_drop_header_text(self) -> str:
        bonus = int(self._config.overlay.shop_bonus_pct)
        bonus_txt = f"상재 +{bonus}%" if bonus > 0 else "상재 기본가"
        return f"획득 아이템 누적 수익 ({bonus_txt} · 더블클릭: 육의전가 설정)"

    def _collect_available_unit_names(self) -> list[str]:
        names: list[str] = []
        seen: set[str] = set()
        pinned = self._config.overlay.pinned_unit_name.strip()
        if pinned:
            names.append(pinned)
            seen.add(pinned.lower())
        for u in self._analytics.snapshot().unit_exp:
            clean = _clean_unit_name(u.unit_name)
            if clean and clean.lower() not in seen:
                names.append(clean)
                seen.add(clean.lower())
        return names

    def _sync_pin_unit_combo_items(self, unit_exp: tuple[Any, ...]) -> None:
        """Keep the quick ★ 추적 용병 dropdown populated without disturbing active typing."""
        if self._pin_unit_combo.hasFocus() or (
            self._pin_unit_combo.lineEdit() is not None and self._pin_unit_combo.lineEdit().hasFocus()
        ):
            return
        pinned = self._config.overlay.pinned_unit_name.strip()
        desired: list[str] = [""]
        seen: set[str] = set()
        if pinned:
            desired.append(pinned)
            seen.add(pinned.lower())
        for u in unit_exp:
            clean = _clean_unit_name(u.unit_name)
            if clean and clean.lower() not in seen:
                desired.append(clean)
                seen.add(clean.lower())

        existing = [self._pin_unit_combo.itemText(i) for i in range(self._pin_unit_combo.count())]
        if existing != desired or self._pin_unit_combo.currentText().strip() != pinned:
            self._pin_unit_combo.blockSignals(True)
            self._pin_unit_combo.clear()
            for item in desired:
                self._pin_unit_combo.addItem(item)
            self._pin_unit_combo.setCurrentText(pinned)
            self._pin_unit_combo.blockSignals(False)

    def _on_pin_combo_committed(self) -> None:
        self.set_pinned_unit_name(self._pin_unit_combo.currentText().strip())

    def _on_unit_row_double_clicked(self, row: int, _col: int) -> None:
        item = self._unit_exp_table.item(row, 0)
        if item is None:
            return
        raw_name = str(item.data(Qt.ItemDataRole.UserRole) or item.text())
        clean = _clean_unit_name(raw_name.lstrip("★ "))
        if not clean:
            return
        # Toggle off if double-clicking the already pinned unit, otherwise pin it
        if self._config.overlay.pinned_unit_name.strip().lower() == clean.lower():
            self.set_pinned_unit_name("")
        else:
            self.set_pinned_unit_name(clean)

    def set_pinned_unit_name(self, name: str, *, save: bool = True) -> None:
        """Set or clear the focused mercenary tracked in Mini HUD & hunting banner."""
        cleaned = name.strip()
        if cleaned == self._config.overlay.pinned_unit_name.strip():
            return
        self._config.overlay.pinned_unit_name = cleaned
        self._sync_pin_unit_combo_items(self._analytics.snapshot().unit_exp)
        if save:
            try:
                save_app_config(self._config, self._config_path)
            except Exception as exc:
                logger.warning("Failed to save pinned_unit_name: %s", exc)
        self._refresh_analytics_views()
        self._refresh_history_views()
        if self._mini_hud_mode:
            self._adjust_mini_hud_width()

    def _resolve_pinned_unit(self, snap: Any) -> tuple[str, Any | None]:
        """Resolve configured pinned mercenary (e.g. '증장천왕') against live party unit EXP."""
        target = self._config.overlay.pinned_unit_name.strip()
        if target:
            t_low = target.lower()
            # 1) Prefer exact match on cleaned name
            for u in snap.unit_exp:
                if _clean_unit_name(u.unit_name).lower() == t_low:
                    return _clean_unit_name(u.unit_name), u
            # 2) Substring match on full unit name (e.g. "증장" -> "[01] 증장천왕 (Lv.258)")
            for u in snap.unit_exp:
                if t_low in u.unit_name.lower():
                    return _clean_unit_name(u.unit_name), u
            return target, None

        if snap.unit_exp:
            top = max(snap.unit_exp, key=lambda u: u.total_exp)
            return _clean_unit_name(top.unit_name), top
        return "", None

    def _open_settings(self) -> None:
        dlg = SettingsDialog(
            self._config,
            available_units=self._collect_available_unit_names(),
            on_export_data=self._export_user_data_dialog,
            on_import_data=self._import_user_data_from_settings,
            parent=self,
        )
        if dlg.exec() == SettingsDialog.DialogCode.Accepted:
            was_live = self._controller.mode == "live"
            self._config = dlg.updated_config
            self._apply_loaded_config_to_ui(save=True)
            if was_live:
                self._connect_to_gersang(silent=False)

    def _apply_loaded_config_to_ui(self, *, save: bool = False) -> None:
        """Apply current `self._config` values cleanly across all managers and UI widgets."""
        ov = self._config.overlay
        self._mouse_clip.set_target_process(self._config.capture.target_process or "Gersang")
        self._window_pos_mgr.set_target_process(self._config.capture.target_process or "Gersang.exe")
        self._window_pos_mgr.set_enabled(self._config.launcher.remember_game_window_pos)
        self._window_pos_mgr.set_saved_positions(self._config.launcher.saved_window_positions)
        self._online_tracker.set_target_process(self._config.capture.target_process or "Gersang.exe")
        self._launcher_tab.refresh_window_pos_ui()
        self._field_overlay.set_target_process(self._config.capture.target_process or "Gersang.exe")
        self._field_overlay.set_calibration(self._build_field_overlay_calibration())
        self._field_overlay.set_enabled(ov.field_monster_overlay_enabled)
        self._btn_field_overlay.blockSignals(True)
        self._btn_field_overlay.setChecked(ov.field_monster_overlay_enabled)
        self._btn_field_overlay.blockSignals(False)
        self._chk_mouse_clip.blockSignals(True)
        self._chk_mouse_clip.setChecked(ov.auto_mouse_clip_in_battle)
        self._chk_mouse_clip.blockSignals(False)
        self._mouse_clip.set_enabled(ov.auto_mouse_clip_in_battle)
        self._analytics.configure_automation(
            auto_start_on_battle=ov.auto_start_hunting,
            afk_timeout_sec=ov.afk_pause_minutes * 60.0,
        )
        if not ov.auto_hide_when_unfocused and self._auto_hidden:
            self._auto_hidden = False
            if not self._manual_hidden:
                self.show()
        self._village_catalog = VillagePriceCatalog.from_game_dir(self._config.game_dir)
        self._price_book.set_village_catalog(self._village_catalog)
        self._price_book.set_shop_bonus_pct(ov.shop_bonus_pct)
        self._lbl_drop_header.setText(self._format_drop_header_text())
        self._analytics.reprice_all_from_book(self._price_book)
        self._sync_pin_unit_combo_items(self._analytics.snapshot().unit_exp)
        self.setWindowOpacity(max(0.35, min(1.0, ov.opacity)))
        if save:
            save_app_config(self._config, self._config_path)
        self._last_mini_chip_sig = ()
        self._sync_hunt_buttons()
        self._refresh_analytics_views()
        self._refresh_history_views()
        if self._mini_hud_mode:
            self._adjust_mini_hud_width()

    def export_user_data_to_path(self, output_path: str | Path) -> BackupSummary:
        """Export current config, hunting history, market logs, item prices, shouts, and dict to ZIP."""
        return export_user_data(
            output_path,
            config=self._config,
            config_path=self._config_path,
            db=self._db,
            price_book_path=self._price_book.path,
            shout_alerts_path=self._shout_alerts._path,
            gersang_dict_path=DEFAULT_DICT_PATH,
        )

    def import_user_data_from_path(
        self,
        archive_path: str | Path,
        *,
        mode: ImportMode = "merge",
    ) -> BackupSummary:
        """Import saved user data from a backup ZIP and reload all live components immediately."""
        summary = import_user_data(
            archive_path,
            mode=mode,
            config_path=self._config_path,
            db=self._db,
            price_book_path=self._price_book.path,
            shout_alerts_path=self._shout_alerts._path,
            gersang_dict_path=DEFAULT_DICT_PATH,
        )
        self._reload_after_data_import()
        return summary

    def _reload_after_data_import(self) -> None:
        if self._config_path.exists():
            self._config = load_app_config(self._config_path)
        self._price_book.load()
        self._shout_alerts.load()
        self._chk_shout_sound.blockSignals(True)
        self._chk_shout_sound.setChecked(self._shout_alerts.sound_enabled)
        self._chk_shout_sound.blockSignals(False)
        self._chk_shout_toast.blockSignals(True)
        self._chk_shout_toast.setChecked(self._shout_alerts.toast_enabled)
        self._chk_shout_toast.blockSignals(False)
        self._refresh_shout_keywords_ui()
        self._rebuild_shout_table()
        self._gersang_dict = load_gersang_dict()
        self._apply_loaded_config_to_ui(save=False)

    def _export_user_data_dialog(self) -> None:
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = str(Path.home() / f"gersang_utility_backup_{stamp}.zip")
        chosen, _ = QFileDialog.getSaveFileName(
            self,
            "저장 데이터 내보내기 (백업)",
            default_name,
            "Gersang 백업 파일 (*.zip)",
        )
        if not chosen:
            return
        try:
            summary = self.export_user_data_to_path(chosen)
        except Exception as exc:
            QMessageBox.warning(self, "내보내기 실패", f"백업 파일을 생성하지 못했습니다:\n{exc}")
            return
        QMessageBox.information(
            self,
            "데이터 내보내기 완료",
            f"저장 데이터를 백업했습니다:\n{summary.path}\n\n"
            f"{summary.format_korean_lines()}\n\n"
            "※ 보안상 저장된 계정 비밀번호(DPAPI)와 웹뷰 세션은 제외되었습니다.",
        )

    def _import_user_data_from_settings(self) -> AppConfig | None:
        return self._config if self._import_user_data_dialog() else None

    def _import_user_data_dialog(self) -> bool:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "저장 데이터 가져오기 (복원)",
            str(Path.home()),
            "Gersang 백업 파일 (*.zip)",
        )
        if not chosen:
            return False
        try:
            preview = inspect_backup_archive(chosen)
        except Exception as exc:
            QMessageBox.warning(self, "백업 파일 오류", f"올바른 백업 파일이 아닙니다:\n{exc}")
            return False

        box = QMessageBox(self)
        box.setWindowTitle("가져오기 방식 선택")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText(
            f"백업 생성 시각: {preview.exported_at or '알 수 없음'}\n\n"
            f"{preview.format_korean_lines()}\n\n"
            "어떻게 복원할까요?"
        )
        btn_merge = box.addButton("병합 가져오기 (권장)", QMessageBox.ButtonRole.AcceptRole)
        btn_overwrite = box.addButton("덮어쓰기 복원", QMessageBox.ButtonRole.DestructiveRole)
        btn_cancel = box.addButton("취소", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(btn_merge)
        box.exec()

        clicked = box.clickedButton()
        if clicked is None or clicked == btn_cancel:
            return False
        mode: ImportMode = "overwrite" if clicked == btn_overwrite else "merge"
        try:
            summary = self.import_user_data_from_path(chosen, mode=mode)
        except Exception as exc:
            QMessageBox.warning(self, "가져오기 실패", f"데이터를 복원하지 못했습니다:\n{exc}")
            return False

        mode_label = "덮어쓰기 복원" if mode == "overwrite" else "병합 가져오기"
        QMessageBox.information(
            self,
            "데이터 가져오기 완료",
            f"[{mode_label}] 완료!\n\n{summary.format_korean_lines()}",
        )
        return True

    def _export_packet_dump(self) -> None:
        """Save recent background captured packets to captures/ for future protocol analysis."""
        if not self._captured_records:
            QMessageBox.information(
                self,
                "저장할 패킷 없음",
                "아직 수집된 패킷이 없습니다.\n[▶ 사냥 시작]을 눌러 거상과 연결된 뒤 다시 시도해 주세요.",
            )
            return

        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        dump_path = Path("captures") / f"packet_dump_{stamp}.jsonl"
        saved_path = save_records_jsonl(list(self._captured_records), dump_path)
        report = analyze_records(self._captured_records)
        QMessageBox.information(
            self,
            "패킷 저장 완료",
            f"저장 위치: {saved_path}\n"
            f"저장된 프레임: {report.frame_count:,}개 ({report.total_bytes:,} B)\n\n"
            "추가 패킷 분석이 필요할 때 이 파일을 전달해 주시면 바로 분석할 수 있습니다.",
        )

    def _reset_hunting_stats(self) -> None:
        self._saved_session_db_id = None
        self._saved_session_uid = ""
        self._analytics.reset_hunting()
        self._sync_hunt_buttons()
        self._refresh_analytics_views()

    def _import_item_catalog(self) -> None:
        """Import bulk item names & shop prices from a CSV or JSON file into ItemPriceBook."""
        path, _ = QFileDialog.getOpenFileName(
            self,
            "아이템 사전 파일 선택 (CSV / JSON)",
            "",
            "Catalog Files (*.csv *.json);;All Files (*.*)",
        )
        if not path:
            return
        try:
            count = self._price_book.import_catalog_file(path)
        except Exception as exc:
            QMessageBox.warning(self, "사전 가져오기 실패", str(exc))
            return
        self._analytics.reprice_all_from_book(self._price_book)
        self._refresh_analytics_views()
        QMessageBox.information(
            self,
            "사전 가져오기 완료",
            f"총 {count:,}개의 아이템 이름/상재가를 등록했습니다.\n"
            "(획득 아이템 표와 저잣거리 목록에 즉시 반영됩니다.)",
        )

    def _clear_market_tracker(self) -> None:
        self._analytics.clear_market()
        self._refresh_analytics_views()

    def _load_village_shop_prices(self) -> None:
        catalog = VillagePriceCatalog.from_game_dir(self._config.game_dir)
        if catalog.item_count == 0:
            QMessageBox.warning(
                self,
                "상재가 데이터 없음",
                f"경로에서 VillageItem 데이터를 찾지 못했습니다:\n{self._config.game_dir}\\Assets\\Data\\VillageItem",
            )
            return

        now = time.time()
        bonus_pct = self._config.overlay.shop_bonus_pct
        # Load top 100 highest-value NPC shop items with resolved names & shop bonus applied
        for entry in catalog.all_items()[:100]:
            resolved_name = self._price_book.resolve_name(
                entry.item_id, f"ITEM#{entry.item_id} (마을#{entry.best_village_id})"
            )
            adj_price = int(round(entry.best_sell_price * (1.0 + bonus_pct / 100.0)))
            self._analytics.ingest(
                MarketEvent(
                    timestamp=now,
                    opcode=0,
                    direction="UNKNOWN",
                    item_id=entry.item_id,
                    item_name=resolved_name,
                    unit_price=adj_price,
                    quantity=entry.total_stock,
                    seller_name=f"마을#{entry.best_village_id} (기본 {entry.best_sell_price:,})",
                    market_action="shop",
                    server_name="상재가",
                )
            )
        self._refresh_analytics_views()
        QMessageBox.information(
            self,
            "거상 상재가 로드 완료",
            f"마을 파일 {catalog.village_files_loaded}개 / 총 {catalog.total_rows_loaded:,}행에서\n"
            f"고유 아이템 {catalog.item_count}종의 상재가(상재 +{bonus_pct}% 반영)를 불러왔습니다.\n"
            "(상위 100종이 시세 트래커에 표시되며, 상단 필터에서 '상재가'만 골라볼 수 있습니다.)",
        )

    # --- Signal Handlers (Main GUI Thread) ---
    def _on_status_changed(self, mode_key: str, status_text: str) -> None:
        self._title_label.setText(f"Gersang Utility · {status_text}")

        dot_colors = {
            "live": "#22C55E",
            "demo": "#38BDF8",
            "replay": "#A855F7",
            "replay_done": "#A855F7",
            "idle": "#94A3B8",
        }
        color = dot_colors.get(mode_key, "#94A3B8")
        self._status_dot.setStyleSheet(f"color: {color}; font-size: 12px;")
        self._mini_dot.setStyleSheet(f"color: {color}; font-size: 11px;")

        if mode_key == "idle":
            self._mouse_clip.set_in_battle(False)
            self._update_mouse_clip_label()

    def _on_error_occurred(self, message: str) -> None:
        QMessageBox.warning(self, "캡처 오류", message)

    def _on_tab_changed(self, index: int) -> None:
        if index == self._shout_tab_index and self._unread_shout_alerts > 0:
            self._unread_shout_alerts = 0
            self._tabs.setTabText(self._shout_tab_index, "사통팔달")
            self._update_mini_shout_badge()
        elif index == self._history_tab_index:
            self._refresh_history_views()

    def _refresh_shout_keywords_ui(self) -> None:
        kws = self._shout_alerts.keywords
        ex_kws = self._shout_alerts.exclude_keywords
        self._shout_kw_combo.clear()
        for kw in kws:
            self._shout_kw_combo.addItem(kw)
        self._shout_ex_combo.clear()
        for ex in ex_kws:
            self._shout_ex_combo.addItem(ex)

        # Rebuild clickable 1-click removable keyword pill chips
        while self._shout_chips_layout.count():
            child = self._shout_chips_layout.takeAt(0)
            w = child.widget()
            if w is not None:
                w.deleteLater()

        if not kws and not ex_kws:
            empty_lbl = QLabel("등록된 알림·제외 키워드 없음 (위 입력창에 단어 입력 후 Enter)")
            empty_lbl.setStyleSheet("color: #64748B; font-size: 11px;")
            self._shout_chips_layout.addWidget(empty_lbl)
        else:
            for kw in kws:
                chip = QPushButton(f"+ {kw} ✕")
                chip.setToolTip(f"클릭하여 알림 키워드 '{kw}' 삭제")
                chip.setStyleSheet(
                    "QPushButton { background-color: rgba(6, 78, 59, 175); color: #6EE7B7; "
                    "border: 1px solid rgba(52, 211, 153, 175); border-radius: 10px; "
                    "padding: 1px 7px; font-size: 11px; font-weight: bold; } "
                    "QPushButton:hover { background-color: rgba(153, 27, 27, 190); "
                    "border-color: #F87171; color: #FEE2E2; }"
                )
                chip.clicked.connect(lambda _chk, k=kw: self._delete_shout_keyword_direct(k))
                self._shout_chips_layout.addWidget(chip)
            for ex in ex_kws:
                chip = QPushButton(f"- {ex} ✕")
                chip.setToolTip(f"클릭하여 제외 키워드 '{ex}' 삭제")
                chip.setStyleSheet(
                    "QPushButton { background-color: rgba(127, 29, 29, 160); color: #FCA5A5; "
                    "border: 1px solid rgba(248, 113, 113, 165); border-radius: 10px; "
                    "padding: 1px 7px; font-size: 11px; font-weight: bold; } "
                    "QPushButton:hover { background-color: rgba(185, 28, 28, 210); color: #FFFFFF; }"
                )
                chip.clicked.connect(lambda _chk, k=ex: self._delete_shout_exclude_direct(k))
                self._shout_chips_layout.addWidget(chip)
        self._shout_chips_layout.addStretch(1)

        parts: list[str] = []
        if kws:
            parts.append(f"알림 {len(kws)}개")
        if ex_kws:
            parts.append(f"제외 {len(ex_kws)}개")
        summary_head = " · ".join(parts) if parts else "전체 사통팔달 모니터링 중"
        self._lbl_shout_kw_summary.setText(f"{summary_head}  |  행 더블클릭: /to 귓속말 복사")

    def _delete_shout_keyword_direct(self, kw: str) -> None:
        if self._shout_alerts.remove_keyword(kw):
            self._refresh_shout_keywords_ui()
            self._rebuild_shout_table()

    def _delete_shout_exclude_direct(self, kw: str) -> None:
        if self._shout_alerts.remove_exclude_keyword(kw):
            self._refresh_shout_keywords_ui()
            self._rebuild_shout_table()

    def _set_shout_trade_filter(self, mode: str) -> None:
        self._shout_trade_filter = mode
        self._rebuild_shout_table()

    def _passes_shout_trade_filter(self, event: ChatEvent) -> bool:
        mode = getattr(self, "_shout_trade_filter", "all")
        if mode == "all":
            return True
        msg = event.message.lower()
        sell_tokens = ("팝니다", "판매", "ㅍㅍ", "ㅍ ", "팝)", "팜)", "ㅍ)")
        buy_tokens = ("삽니다", "구매", "매입", "ㅅㅅ", "ㅅ ", "삼)", "삼 ", "구함")
        if mode == "sell":
            return any(t in msg for t in sell_tokens) or msg.endswith("ㅍ")
        if mode == "buy":
            return any(t in msg for t in buy_tokens) or msg.endswith("ㅅ")
        return True

    def _add_shout_keyword(self) -> None:
        raw = self._shout_kw_edit.text().strip()
        if not raw:
            return
        added = 0
        for part in raw.split(","):
            if self._shout_alerts.add_keyword(part):
                added += 1
        self._shout_kw_edit.clear()
        if added > 0:
            self._refresh_shout_keywords_ui()
            self._rebuild_shout_table()

    def _remove_shout_keyword(self) -> None:
        kw = self._shout_kw_combo.currentText().strip()
        if kw and self._shout_alerts.remove_keyword(kw):
            self._refresh_shout_keywords_ui()
            self._rebuild_shout_table()

    def _add_shout_exclude_keyword(self) -> None:
        raw = self._shout_ex_edit.text().strip()
        if not raw:
            return
        added = 0
        for part in raw.split(","):
            if self._shout_alerts.add_exclude_keyword(part):
                added += 1
        self._shout_ex_edit.clear()
        if added > 0:
            self._refresh_shout_keywords_ui()
            self._rebuild_shout_table()

    def _remove_shout_exclude_keyword(self) -> None:
        kw = self._shout_ex_combo.currentText().strip()
        if kw and self._shout_alerts.remove_exclude_keyword(kw):
            self._refresh_shout_keywords_ui()
            self._rebuild_shout_table()

    def _clear_shout_feed(self) -> None:
        self._shout_history.clear()
        self._shout_table.setRowCount(0)

    def _match_shout_keywords_pure(self, event: ChatEvent) -> tuple[str, ...]:
        """Pure keyword match check without mutating alert cooldown state (for live re-filtering)."""
        kws = self._shout_alerts.keywords
        if not kws:
            return ()
        hay = "".join(f"{event.sender_name} {event.message}".lower().split())
        if any("".join(ex.lower().split()) in hay for ex in self._shout_alerts.exclude_keywords):
            return ()
        return tuple(kw for kw in kws if "".join(kw.lower().split()) in hay)

    def _append_shout_row(self, event: ChatEvent, matched_kws: tuple[str, ...]) -> None:
        row = self._shout_table.rowCount()
        if row >= 300:
            self._shout_table.removeRow(0)
            row = self._shout_table.rowCount()
        self._shout_table.insertRow(row)

        ts_str = datetime.datetime.fromtimestamp(event.timestamp).strftime("%H:%M:%S")
        tag_str = ", ".join(matched_kws)
        t_item = QTableWidgetItem(ts_str)
        t_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        t_item.setForeground(QColor("#94A3B8"))

        s_item = QTableWidgetItem(event.sender_name)
        s_item.setForeground(QColor("#38BDF8"))
        s_item.setToolTip(f"더블클릭하여 '/to {event.sender_name} ' 복사")

        m_item = QTableWidgetItem(event.message)
        m_item.setToolTip(f"[{event.sender_name}] {event.message}")

        a_item = QTableWidgetItem(tag_str)
        a_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

        items = [t_item, s_item, m_item, a_item]
        if matched_kws:
            for item in items:
                item.setForeground(QColor("#FACC15"))
                item.setBackground(QColor(113, 63, 18, 145))
        for col, item in enumerate(items):
            self._shout_table.setItem(row, col, item)

    def _rebuild_shout_table(self) -> None:
        """Immediately re-filter all received shouts when trade mode, '매칭만', search text, or keywords change."""
        only_match = self._chk_shout_only_match.isChecked()
        query = self._shout_search_edit.text().strip().lower()
        self._shout_table.setRowCount(0)
        for ev in self._shout_history:
            matched = self._match_shout_keywords_pure(ev)
            if only_match and not matched:
                continue
            if not self._passes_shout_trade_filter(ev):
                continue
            if query and query not in f"{ev.sender_name} {ev.message}".lower():
                continue
            self._append_shout_row(ev, matched)
        self._shout_table.scrollToBottom()

    def _on_shout_sound_toggled(self, checked: bool) -> None:
        self._shout_alerts.sound_enabled = checked

    def _on_shout_toast_toggled(self, checked: bool) -> None:
        self._shout_alerts.toast_enabled = checked

    def _copy_selected_shout_nick(self) -> None:
        row = self._shout_table.currentRow()
        if row < 0:
            return
        item = self._shout_table.item(row, 1)
        if item is None or not item.text().strip():
            return
        nick = item.text().strip()
        whisper_cmd = f"/to {nick} "
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(whisper_cmd)
        self._lbl_shout_kw_summary.setText(f"✓ 클립보드 복사됨: '{whisper_cmd}' (게임에 Ctrl+V)")

    def _play_shout_beep(self) -> None:
        if sys.platform == "win32":
            try:
                import winsound

                winsound.MessageBeep(winsound.MB_ICONASTERISK)
                return
            except Exception:
                pass
        QApplication.beep()

    def _handle_shout_event_ui(self, event: ChatEvent) -> None:
        self._shout_history.append(event)
        match = self._shout_alerts.evaluate(event)
        matched_kws = match.matched_keywords if match is not None else ()

        query = self._shout_search_edit.text().strip().lower()
        passes_filter = (
            (not self._chk_shout_only_match.isChecked() or bool(matched_kws))
            and self._passes_shout_trade_filter(event)
            and (not query or query in f"{event.sender_name} {event.message}".lower())
        )
        if passes_filter:
            self._append_shout_row(event, matched_kws)
            self._shout_table.scrollToBottom()

        tag_str = ", ".join(matched_kws)
        if match is not None and not match.is_duplicate:
            if self._chk_shout_sound.isChecked():
                self._play_shout_beep()
            if self._chk_shout_toast.isChecked() and self._tray_icon is not None:
                self._tray_icon.showMessage(
                    f"사통팔달 알림 [{tag_str}]",
                    f"{event.sender_name}: {event.message}",
                    QSystemTrayIcon.MessageIcon.Information,
                    4000,
                )
            if self._mini_hud_mode or self._tabs.currentIndex() != self._shout_tab_index:
                self._unread_shout_alerts += 1
                self._tabs.setTabText(
                    self._shout_tab_index,
                    f"사통팔달 ({self._unread_shout_alerts})",
                )
                self._update_mini_shout_badge()

    def _on_mouse_clip_toggled(self, checked: bool) -> None:
        self._config.overlay.auto_mouse_clip_in_battle = checked
        self._mouse_clip.set_enabled(checked)
        try:
            save_app_config(self._config, self._config_path)
        except Exception:
            pass
        self._update_mouse_clip_label()

    def _emergency_unlock_mouse(self) -> None:
        self._mouse_clip.emergency_unlock()
        self._update_mouse_clip_label()

    def _update_mouse_clip_label(self) -> None:
        if not self._mouse_clip.enabled:
            self._lbl_mouse_clip_status.setText("")
            return
        if self._mouse_clip.is_clipped:
            self._lbl_mouse_clip_status.setText("마우스 가둠 활성 (F11 해제)")
            self._lbl_mouse_clip_status.setStyleSheet("color: #4ADE80; font-weight: bold; font-size: 11px;")
        elif self._mouse_clip.in_battle:
            self._lbl_mouse_clip_status.setText("전투 중 (게임 창 포커스 시 가둠)")
            self._lbl_mouse_clip_status.setStyleSheet("color: #FBBF24; font-size: 11px;")
        else:
            self._lbl_mouse_clip_status.setText("필드 대기 (가두기 OFF)")
            self._lbl_mouse_clip_status.setStyleSheet("color: #94A3B8; font-size: 11px;")

    def _on_game_window_positions_changed(self, positions: dict[str, list[int]]) -> None:
        self._config.launcher.saved_window_positions = positions
        try:
            save_app_config(self._config, self._config_path)
        except Exception as exc:
            logger.warning("Failed to persist saved_window_positions: %s", exc)
        if hasattr(self, "_launcher_tab"):
            self._launcher_tab.refresh_window_pos_ui()

    def _on_fast_window_tick(self) -> None:
        """100ms watchdog: keep battle ClipCursor solid, sync auto-hide & restore game window position."""
        if self._mouse_clip.enabled:
            self._mouse_clip.sync()
            self._update_mouse_clip_label()
        self._sync_auto_hide_with_game_window()
        if (
            self._window_pos_mgr.enabled
            and os.environ.get("QT_QPA_PLATFORM") != "offscreen"
        ):
            now = time.monotonic()
            if (now - self._last_win_pos_sync) >= 0.5:
                self._last_win_pos_sync = now
                self._window_pos_mgr.sync(now=now)

    def _sync_auto_hide_with_game_window(self) -> None:
        if not self._config.overlay.auto_hide_when_unfocused:
            return
        if os.environ.get("QT_QPA_PLATFORM") == "offscreen":
            return
        if self._manual_hidden:
            return

        game_or_self = self._mouse_clip.is_game_or_self_foreground()
        if game_or_self and self._auto_hidden:
            self._auto_hidden = False
            self.show()
            self.raise_()
        elif not game_or_self and self.isVisible():
            self._auto_hidden = True
            self.hide()

    def _handle_satiety_event(self, event: SatietyEvent) -> None:
        threshold = self._config.overlay.satiety_alert_threshold
        if threshold <= 0:
            self._low_satiety_alerted = False
            return
        if event.satiety <= threshold:
            if not self._low_satiety_alerted:
                self._low_satiety_alerted = True
                self._play_shout_beep()
                if self._tray_icon is not None:
                    self._tray_icon.showMessage(
                        "포만감 부족 경고!",
                        f"현재 포만감이 {event.satiety:,} (기준 {threshold:,} 이하)입니다. 음식을 보충해 주세요!",
                        QSystemTrayIcon.MessageIcon.Warning,
                        5000,
                    )
        else:
            # Recovered above threshold -> arm alert again for next drop
            self._low_satiety_alerted = False

    # --- Hunting History Calendar & Spot Comparison Tab ---
    def _refresh_history_views(self) -> None:
        self._highlight_calendar_month()
        self._on_calendar_date_selected()
        self._refresh_ground_comparison_table()

    def _highlight_calendar_month(self) -> None:
        year = self._history_calendar.yearShown()
        month = self._history_calendar.monthShown()
        dates = self._db.get_session_dates_in_month(year, month)

        # Reset visible month day formatting first
        default_fmt = QTextCharFormat()
        days_in_month = QDate(year, month, 1).daysInMonth()
        for day in range(1, days_in_month + 1):
            self._history_calendar.setDateTextFormat(QDate(year, month, day), default_fmt)

        # Highlight recorded dates
        marked_fmt = QTextCharFormat()
        marked_fmt.setBackground(QColor(16, 185, 129, 120))
        marked_fmt.setForeground(QColor("#F8FAFC"))
        marked_fmt.setFontWeight(QFont.Weight.Bold)
        for d_str in dates:
            parts = d_str.split("-")
            if len(parts) == 3:
                try:
                    qd = QDate(int(parts[0]), int(parts[1]), int(parts[2]))
                    if qd.isValid():
                        self._history_calendar.setDateTextFormat(qd, marked_fmt)
                except ValueError:
                    pass

    def _jump_calendar_today(self) -> None:
        self._history_calendar.setSelectedDate(QDate.currentDate())
        self._refresh_history_views()

    def _extract_session_pinned_exp(self, session: dict[str, Any]) -> tuple[str, int, bool]:
        """Extract gained EXP for the starred mercenary (or top unit if none starred) from a session."""
        units = list(session.get("unit_exp") or [])
        pinned = self._config.overlay.pinned_unit_name.strip()
        if pinned:
            pinned_low = pinned.lower()
            matched_exp = 0
            matched_name = pinned
            matched = False
            for u in units:
                raw_name = str(u.get("unit_name", ""))
                if pinned_low in raw_name.lower():
                    matched_exp += int(u.get("total_exp", 0) or 0)
                    matched_name = _clean_unit_name(raw_name) or pinned
                    matched = True
            return matched_name, matched_exp, matched

        if units:
            top_u = max(units, key=lambda u: int(u.get("total_exp", 0) or 0))
            top_exp = int(top_u.get("total_exp", 0) or 0)
            top_name = _clean_unit_name(str(top_u.get("unit_name", ""))) or "대표 용병"
            return top_name, top_exp, top_exp > 0
        return "대표 용병", 0, False

    def _on_calendar_date_selected(self) -> None:
        qd = self._history_calendar.selectedDate()
        date_str = qd.toString("yyyy-MM-dd")
        sessions = self._db.get_sessions_by_date(date_str)
        self._date_sessions_cache = sessions
        self._lbl_selected_date.setText(f"{date_str} 사냥 기록 ({len(sessions)}건)")

        pinned_label = self._config.overlay.pinned_unit_name.strip() or "대표 용병"
        if self._lbl_day_exp_title is not None:
            self._lbl_day_exp_title.setText(f"★ {pinned_label} 누적 EXP")
        self._date_sessions_table.setHorizontalHeaderLabels(
            ["종료", "사냥터", "시간", f"★ {pinned_label} EXP", "누적 수익"]
        )

        if sessions:
            tot_sec = sum(float(s["elapsed_sec"] or 0.0) for s in sessions)
            tot_exp = sum(int(s["total_exp"] or 0) for s in sessions)
            tot_rev = sum(int(s["total_revenue"] or 0) for s in sessions)
            tot_bat = sum(int(s["battle_count"] or 0) for s in sessions)
            tot_pinned_exp = 0
            any_pinned_match = False
            for s in sessions:
                _nm, p_exp, matched = self._extract_session_pinned_exp(s)
                if matched:
                    tot_pinned_exp += p_exp
                    any_pinned_match = True
            hh, rem = divmod(int(tot_sec), 3600)
            mm, _ss = divmod(rem, 60)
            dur_tot = f"{hh}시간 {mm}분" if hh > 0 else f"{mm}분"
            self._lbl_day_time.setText(f"{dur_tot} ({len(sessions)}회)")
            self._lbl_day_exp.setText(
                format_korean_unit(tot_pinned_exp, signed=True) if any_pinned_match else "+0"
            )
            self._lbl_day_exp.setToolTip(
                f"★ {pinned_label} 누적: +{tot_pinned_exp:,} EXP (파티 전체 총 EXP: +{tot_exp:,})"
            )
            self._lbl_day_rev.setText(f"{format_korean_unit(tot_rev)} 냥")
            self._lbl_daily_summary.setText(
                f"📅 {date_str} 합계: {len(sessions)}회 · {dur_tot} (전투 {tot_bat:,}회)  |  "
                f"★ {pinned_label} {format_korean_unit(tot_pinned_exp, signed=True)}  |  "
                f"총 EXP {format_korean_unit(tot_exp, signed=True)}  |  "
                f"누적 수익 {format_korean_unit(tot_rev)} 냥"
            )
        else:
            self._lbl_day_time.setText("0분 (0회)")
            self._lbl_day_exp.setText("+0")
            self._lbl_day_exp.setToolTip("")
            self._lbl_day_rev.setText("0 냥")
            self._lbl_daily_summary.setText(f"📅 {date_str} 합계: 저장된 사냥 기록 없음")

        self._date_sessions_table.setRowCount(len(sessions))
        for r, s in enumerate(sessions):
            ended_str = datetime.datetime.fromtimestamp(s["ended_at"]).strftime("%H:%M")
            sec = int(s["elapsed_sec"])
            mm, ss = divmod(sec, 60)
            hh, mm = divmod(mm, 60)
            dur_str = f"{hh}:{mm:02d}:{ss:02d}" if hh > 0 else f"{mm:02d}:{ss:02d}"

            t_item = QTableWidgetItem(ended_str)
            t_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            t_item.setForeground(QColor("#94A3B8"))
            t_item.setData(Qt.ItemDataRole.UserRole, int(s["id"]))
            self._date_sessions_table.setItem(r, 0, t_item)
            self._date_sessions_table.setItem(r, 1, QTableWidgetItem(str(s["hunting_ground"])))

            d_item = QTableWidgetItem(dur_str)
            d_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._date_sessions_table.setItem(r, 2, d_item)

            u_name, u_exp, u_matched = self._extract_session_pinned_exp(s)
            if u_matched:
                exp_txt = format_korean_unit(u_exp, signed=True)
                exp_color = QColor("#4ADE80")
                exp_tip = f"★ {u_name}: +{u_exp:,} EXP (전체 총 EXP: +{int(s['total_exp']):,})"
            else:
                exp_txt = "-"
                exp_color = QColor("#64748B")
                exp_tip = f"해당 기록에 {pinned_label} 경험치 없음 (전체 총 EXP: +{int(s['total_exp']):,})"
            pinned_exp_item = QTableWidgetItem(exp_txt)
            pinned_exp_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            pinned_exp_item.setForeground(exp_color)
            pinned_exp_item.setToolTip(exp_tip)
            self._date_sessions_table.setItem(r, 3, pinned_exp_item)

            rev_val = int(s["total_revenue"] or 0)
            rev_item = QTableWidgetItem(f"{format_korean_unit(rev_val)} 냥")
            rev_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            rev_item.setForeground(QColor("#FACC15"))
            rev_item.setToolTip(
                f"누적 수익: {rev_val:,} 냥 (금전 {int(s['total_gold'] or 0):,} + 아이템 {int(s['total_drop_value'] or 0):,})"
            )
            self._date_sessions_table.setItem(r, 4, rev_item)

        if sessions:
            self._date_sessions_table.selectRow(0)
            self._show_history_session_detail(sessions[0])
        else:
            self._lbl_session_detail.setText(f"{date_str}에 저장된 사냥 기록이 없습니다.")

    def _on_history_session_selected(self) -> None:
        row = self._date_sessions_table.currentRow()
        if 0 <= row < len(self._date_sessions_cache):
            self._show_history_session_detail(self._date_sessions_cache[row])

    def _show_history_session_detail(self, s: dict[str, Any]) -> None:
        units = list(s.get("unit_exp") or [])
        drops = list(s.get("drops") or [])
        pinned = self._config.overlay.pinned_unit_name.strip().lower()

        # Put configured ★ pinned mercenary (e.g. 증장천왕) first, then highest-EXP units
        pinned_unit = None
        others = []
        for u in units:
            uname = str(u.get("unit_name", "?"))
            if pinned and pinned_unit is None and pinned in uname.lower():
                pinned_unit = u
            else:
                others.append(u)
        others.sort(key=lambda u: int(u.get("total_exp", 0)), reverse=True)
        ordered_units: list[str] = []
        if pinned_unit is not None:
            p_nm = _clean_unit_name(str(pinned_unit.get("unit_name", "?")))
            ordered_units.append(
                f"★ {p_nm} {format_korean_unit(int(pinned_unit.get('total_exp', 0)), signed=True)}"
            )
        for u in others[: (3 if pinned_unit is not None else 4)]:
            u_nm = _clean_unit_name(str(u.get("unit_name", "?")))
            ordered_units.append(f"{u_nm} {format_korean_unit(int(u.get('total_exp', 0)), signed=True)}")
        unit_txt = " · ".join(ordered_units) or "기록 없음"

        drop_parts: list[str] = []
        for d in drops[:4]:
            d_val = int(d.get("total_value", 0))
            val_tag = f"({format_korean_unit(d_val)})" if d_val > 0 else ""
            drop_parts.append(f"{d.get('item_name', '?')}×{int(d.get('count', 0))}{val_tag}")
        drop_txt = ", ".join(drop_parts) or "드랍 없음"

        st_str = datetime.datetime.fromtimestamp(float(s["started_at"])).strftime("%H:%M")
        en_str = datetime.datetime.fromtimestamp(float(s["ended_at"])).strftime("%H:%M")
        self._lbl_session_detail.setText(
            f"[{s['hunting_ground']}] {st_str}~{en_str} · 전투 {s['battle_count']}회 · 처치 {s['kill_count']}마리 · "
            f"총 EXP {format_korean_unit(int(s['total_exp']), signed=True)} · "
            f"총 수익 {format_korean_unit(int(s['total_revenue']))}냥 "
            f"(금전 {format_korean_unit(int(s['total_gold']))} + 아이템 {format_korean_unit(int(s['total_drop_value']))})\n"
            f"용병 EXP: {unit_txt}\n주요 드랍: {drop_txt}"
        )

    def _edit_selected_history_ground(self) -> None:
        row = self._date_sessions_table.currentRow()
        if not (0 <= row < len(self._date_sessions_cache)):
            return
        sess = self._date_sessions_cache[row]
        new_name, ok = QInputDialog.getText(
            self,
            "사냥터 이름 수정",
            "사냥터 이름을 입력하세요:",
            text=str(sess["hunting_ground"]),
        )
        if ok and new_name.strip():
            self._db.update_hunting_session_ground(int(sess["id"]), new_name.strip())
            self._refresh_history_views()

    def _delete_selected_history_session(self, *, skip_confirm: bool = False) -> None:
        row = self._date_sessions_table.currentRow()
        if not (0 <= row < len(self._date_sessions_cache)):
            return
        sess = self._date_sessions_cache[row]
        if not skip_confirm:
            reply = QMessageBox.question(
                self,
                "사냥 기록 삭제 확인",
                f"선택한 [{sess['hunting_ground']}] 기록(수익 {format_korean_unit(int(sess['total_revenue']))}냥)을 삭제할까요?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        deleted_id = int(sess["id"])
        self._db.delete_hunting_session(deleted_id)
        if self._saved_session_db_id == deleted_id:
            self._saved_session_db_id = None
        self._refresh_history_views()

    def _deduplicate_history_sessions(self) -> None:
        removed = self._db.deduplicate_hunting_sessions()
        self._refresh_history_views()
        if removed > 0:
            QMessageBox.information(
                self,
                "중복 기록 정리 완료",
                f"동일 사냥 세션의 누적 중복 기록 {removed}건을 정리했습니다.",
            )
        else:
            QMessageBox.information(
                self,
                "중복 기록 없음",
                "정리할 중복 사냥 기록이 없습니다.",
            )

    def _refresh_ground_comparison_table(self) -> None:
        pinned_name = self._config.overlay.pinned_unit_name.strip()
        pinned_label = pinned_name or "대표 용병"
        self._ground_compare_table.setHorizontalHeaderLabels(
            ["사냥터", "횟수", "총 시간", f"★ {pinned_label} 누적 EXP", "누적 수익"]
        )
        rows = self._db.get_hunting_ground_comparison(
            pinned_unit_name=pinned_name,
            sort_by="total_revenue",
        )
        medals = ("🥇 ", "🥈 ", "🥉 ")
        self._ground_compare_table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            tot_sec = int(row["total_elapsed_sec"] or 0)
            hh, rem = divmod(tot_sec, 3600)
            mm, _ss = divmod(rem, 60)
            dur_str = f"{hh}시간 {mm}분" if hh > 0 else f"{mm}분"
            prefix = medals[r] if r < len(medals) else ""
            g_item = QTableWidgetItem(f"{prefix}{row['hunting_ground']}")
            self._ground_compare_table.setItem(r, 0, g_item)

            cnt_item = QTableWidgetItem(f"{int(row['session_count'])}회")
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._ground_compare_table.setItem(r, 1, cnt_item)

            dur_item = QTableWidgetItem(dur_str)
            dur_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._ground_compare_table.setItem(r, 2, dur_item)

            pinned_exp_val = int(row.get("pinned_unit_exp") or 0)
            matched = bool(row.get("pinned_unit_matched"))
            if matched:
                p_exp_item = QTableWidgetItem(format_korean_unit(pinned_exp_val, signed=True))
                p_exp_item.setForeground(QColor("#4ADE80"))
                p_exp_item.setToolTip(
                    f"★ {pinned_label} 누적: +{pinned_exp_val:,} EXP (전체 총 EXP: +{int(row['total_exp'] or 0):,})"
                )
            else:
                p_exp_item = QTableWidgetItem("-")
                p_exp_item.setForeground(QColor("#64748B"))
                p_exp_item.setToolTip(
                    f"해당 사냥터에 {pinned_label} 경험치 기록 없음 (전체 총 EXP: +{int(row['total_exp'] or 0):,})"
                )
            p_exp_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._ground_compare_table.setItem(r, 3, p_exp_item)

            rev_val = int(row["total_revenue"] or 0)
            tot_rev = QTableWidgetItem(f"{format_korean_unit(rev_val)} 냥")
            tot_rev.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            tot_rev.setForeground(QColor("#FACC15"))
            tot_rev.setToolTip(f"누적 수익: {rev_val:,} 냥")
            self._ground_compare_table.setItem(r, 4, tot_rev)

    def _build_field_overlay_calibration(self) -> FieldOverlayCalibration:
        ov = self._config.overlay
        return FieldOverlayCalibration(
            tile_w=ov.field_overlay_tile_w,
            tile_h=ov.field_overlay_tile_h,
            offset_x=ov.field_overlay_offset_x,
            offset_y=ov.field_overlay_offset_y,
            axis_mode=ov.field_overlay_axis_mode,
            show_in_battle=ov.field_overlay_show_in_battle,
            only_last_hunted=ov.field_overlay_only_last_hunted,
            battle_reveal_enabled=ov.field_overlay_battle_reveal_enabled,
            battle_reveal_sec=ov.field_overlay_battle_reveal_sec,
        )

    def _on_field_overlay_toggled(self, checked: bool) -> None:
        self._config.overlay.field_monster_overlay_enabled = checked
        self._field_overlay.set_calibration(self._build_field_overlay_calibration())
        self._field_overlay.set_enabled(checked)
        try:
            save_app_config(self._config, self._config_path)
        except Exception as exc:
            logger.warning("Failed to save field_monster_overlay_enabled: %s", exc)

    def _on_event_received(self, event: PacketEvent) -> None:
        if isinstance(event, FieldRadarEvent):
            self._field_overlay.update_radar(event)
            return
        if isinstance(event, BattleStateEvent):
            self._mouse_clip.set_in_battle(event.in_battle)
            self._field_overlay.set_in_battle(event.in_battle)
            self._update_mouse_clip_label()
            # If auto-start began a brand-new session UID, clear previous saved row reference
            cur_uid = self._analytics.session_uid
            if cur_uid and cur_uid != self._saved_session_uid:
                self._saved_session_db_id = None
                self._saved_session_uid = ""
            self._sync_hunt_buttons()
        elif isinstance(event, SatietyEvent):
            self._handle_satiety_event(event)
        elif isinstance(event, MarketEvent) and event.server_name == "상재학습":
            # Immediately reprice already-dropped items with the newly learned 상재가!
            self._analytics.reprice_all_from_book(self._price_book)
            self._sync_finalized_session_after_reprice()
            self._refresh_analytics_views()
        elif isinstance(event, ChatEvent) and event.channel == "shout":
            self._handle_shout_event_ui(event)

    def _on_bazaar_cell_double_clicked(self, row: int, col: int) -> None:
        """Smart double-click: seller column or mercenary row copies /to nick; item opens price/name editor."""
        if col == 4:
            self._copy_selected_bazaar_seller()
            return
        item_cell = self._bazaar_table.item(row, 1)
        if item_cell is None:
            return
        meta = item_cell.data(Qt.ItemDataRole.UserRole)
        if isinstance(meta, tuple) and len(meta) == 2 and str(meta[0]) == "merc":
            self._copy_selected_bazaar_seller()
            return
        self._edit_selected_bazaar_item()

    def _edit_selected_bazaar_item(self) -> None:
        row = self._bazaar_table.currentRow()
        if row < 0:
            return
        item_cell = self._bazaar_table.item(row, 1)
        if item_cell is None:
            return
        meta = item_cell.data(Qt.ItemDataRole.UserRole)
        if not isinstance(meta, tuple) or len(meta) != 2:
            return
        kind, item_id = str(meta[0]), int(meta[1])
        if kind != "item" or item_id <= 0:
            QMessageBox.information(self, "용병 항목", "용병 슬롯이 아닌 아이템 항목을 선택해 주세요.")
            return
        observed_mkt = self._get_observed_min_market_price(item_id)
        dlg = ItemPriceDialog(
            item_id=item_id,
            price_book=self._price_book,
            current_name=item_cell.text(),
            observed_market_price=observed_mkt,
            prefer_market_mode=True,
            parent=self,
        )
        if dlg.exec() == ItemPriceDialog.DialogCode.Accepted:
            self._analytics.reprice_all_from_book(self._price_book)
            self._refresh_analytics_views()

    def _copy_selected_bazaar_seller(self) -> None:
        row = self._bazaar_table.currentRow()
        if row < 0:
            return
        cell = self._bazaar_table.item(row, 4)
        if cell is None:
            return
        seller = cell.text().strip()
        if not seller or seller.startswith("상점#"):
            QMessageBox.information(
                self,
                "닉네임 미수신",
                "인게임에서 해당 상점에 마우스를 올리거나 클릭하면 닉네임이 자동 반영됩니다.",
            )
            return
        whisper_cmd = f"/to {seller} "
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(whisper_cmd)
        self._bazaar_toast_text = f"✓ 클립보드 복사됨: '{whisper_cmd}' (게임에 Ctrl+V)"
        self._bazaar_toast_until = time.time() + 3.0
        self._lbl_bazaar_summary.setText(self._bazaar_toast_text)

    def _refresh_bazaar_table(self, stalls: tuple[Any, ...], map_id: int) -> None:
        if not stalls:
            if self._bazaar_table.rowCount() > 0:
                self._bazaar_table.setRowCount(0)
            if time.time() >= self._bazaar_toast_until:
                self._lbl_bazaar_summary.setText(
                    "저잣거리 입장 시 주변 좌판의 구매·판매 품목이 자동으로 표시됩니다."
                )
            return

        query = self._bazaar_filter_edit.text().strip().lower()
        type_filter = str(self._bazaar_type_combo.currentData() or "all")
        kind_filter = str(self._bazaar_kind_combo.currentData() or "all")

        sell_stalls = sum(1 for s in stalls if s.shop_type == "sell")
        buy_stalls = sum(1 for s in stalls if s.shop_type == "buy")

        flat_rows: list[tuple[str, str, str, str, str, tuple[str, int]]] = []
        for s in stalls:
            if type_filter != "all" and s.shop_type != type_filter:
                continue
            type_kor = "판매" if s.shop_type == "sell" else "구매"
            coord_str = f"({s.pos_x}, {s.pos_y})"
            for ent in s.items:
                if kind_filter != "all" and ent.kind != kind_filter:
                    continue
                display_name = (
                    self._price_book.resolve_name(ent.item_id, ent.item_name)
                    if ent.kind == "item"
                    else ent.item_name
                )
                kind_str = f"용병 Lv.{ent.level}" if ent.kind == "merc" else "아이템"
                if query:
                    hay = f"{display_name} {s.seller_name} {type_kor} {kind_str} {ent.item_id}".lower()
                    if query not in hay:
                        continue
                flat_rows.append(
                    (type_kor, display_name, kind_str, coord_str, s.seller_name, (ent.kind, ent.item_id))
                )

        if time.time() < self._bazaar_toast_until:
            self._lbl_bazaar_summary.setText(self._bazaar_toast_text)
        else:
            map_name = self._gersang_dict.get("maps", {}).get(str(map_id)) or f"맵 #{map_id}"
            self._lbl_bazaar_summary.setText(
                f"{map_name} 좌판 {len(stalls)}개 (판매 {sell_stalls} · 구매 {buy_stalls}) · "
                f"표시 {len(flat_rows)}건"
            )

        prev_row = self._bazaar_table.currentRow()
        prev_scroll = self._bazaar_table.verticalScrollBar().value()
        self._bazaar_table.setRowCount(len(flat_rows))
        for r, (type_kor, display_name, kind_str, coord_str, seller, meta) in enumerate(flat_rows):
            t_item = QTableWidgetItem(type_kor)
            t_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            t_item.setForeground(QColor("#4ADE80") if type_kor == "판매" else QColor("#FACC15"))

            n_item = QTableWidgetItem(display_name)
            n_item.setData(Qt.ItemDataRole.UserRole, meta)
            if meta[0] == "item" and display_name.upper().startswith("ITEM#"):
                n_item.setForeground(QColor("#FBBF24"))
                n_item.setToolTip("더블클릭하여 한글 이름 및 육의전가 등록")
            elif meta[0] == "merc":
                n_item.setForeground(QColor("#DDD6FE"))

            k_item = QTableWidgetItem(kind_str)
            k_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            k_item.setForeground(QColor("#C4B5FD") if meta[0] == "merc" else QColor("#94A3B8"))

            c_item = QTableWidgetItem(coord_str)
            c_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            c_item.setForeground(QColor("#7DD3FC"))

            s_item = QTableWidgetItem(seller)
            if seller and not seller.startswith("상점#"):
                s_item.setForeground(QColor("#38BDF8"))
                s_item.setToolTip(f"더블클릭하여 '/to {seller} ' 복사")
            else:
                s_item.setForeground(QColor("#64748B"))

            self._bazaar_table.setItem(r, 0, t_item)
            self._bazaar_table.setItem(r, 1, n_item)
            self._bazaar_table.setItem(r, 2, k_item)
            self._bazaar_table.setItem(r, 3, c_item)
            self._bazaar_table.setItem(r, 4, s_item)
        if 0 <= prev_row < len(flat_rows):
            self._bazaar_table.setCurrentCell(prev_row, 0)
        self._bazaar_table.verticalScrollBar().setValue(prev_scroll)

    def _build_mini_hud_chips(
        self,
        snap: Any,
        elapsed_str: str,
        sat_mini: str,
        fmap: Any,
        stalls: tuple[Any, ...],
    ) -> list[tuple[str, str, str]]:
        """Build color-coded Mini HUD chip specs as (text, stylesheet, tooltip)."""
        fields = self._config.overlay.mini_hud_fields or ["elapsed", "pinned_unit", "exp_per_hour", "total_revenue"]
        afk_tag = " [AFK]" if snap.is_afk_paused else ""
        safe_hours = max(1.0, snap.elapsed_sec) / 3600.0
        sat_thresh = self._config.overlay.satiety_alert_threshold
        low_sat = snap.current_satiety is not None and sat_thresh > 0 and snap.current_satiety <= sat_thresh

        compact_pill = self._mini_responsive_tier != "wide"

        def _pill_style(fg: str, bg: str, border: str, *, bold: bool = True) -> str:
            weight = "bold" if bold else "normal"
            pad = "1px 6px" if compact_pill else "2px 7px"
            fsize = "10.5px" if compact_pill else "11px"
            return (
                f"color: {fg}; background-color: {bg}; border: 1px solid {border}; "
                f"border-radius: 5px; padding: {pad}; font-weight: {weight}; font-size: {fsize};"
            )

        chips: list[tuple[str, str, str]] = []
        online_snap = self._online_tracker.snapshot()
        for key in fields:
            if key == "online_time":
                if online_snap.is_connected:
                    o_txt = f"🕒 접속 {online_snap.formatted_short}"
                    o_style = _pill_style("#7DD3FC", "rgba(12, 74, 110, 160)", "rgba(56, 189, 248, 165)")
                else:
                    o_txt = "🕒 미접속"
                    o_style = _pill_style("#94A3B8", "rgba(30, 41, 59, 185)", "rgba(71, 85, 105, 115)", bold=False)
                chips.append((o_txt, o_style, online_snap.tooltip_text))
            elif key == "elapsed":
                style = (
                    _pill_style("#FDBA74", "rgba(154, 52, 18, 120)", "rgba(251, 146, 60, 180)")
                    if snap.is_afk_paused
                    else _pill_style("#F8FAFC", "rgba(30, 41, 59, 210)", "rgba(100, 116, 139, 140)")
                )
                chips.append((f"⏱ {elapsed_str}{afk_tag}", style, "순수 사냥 측정 시간 (자리비움 자동 제외)"))
            elif key == "pinned_unit":
                p_name, p_unit = self._resolve_pinned_unit(snap)
                if p_name:
                    if p_unit is not None:
                        u_hr = p_unit.total_exp / safe_hours
                        txt = f"★ {p_name} {format_korean_unit(p_unit.total_exp, signed=True)}"
                        tip = (
                            f"집중 추적 용병: {p_unit.unit_name}\n"
                            f"누적 EXP: +{p_unit.total_exp:,}\n"
                            f"시간당 EXP: +{u_hr:,.0f} /h"
                        )
                    else:
                        txt = f"★ {p_name} +0"
                        tip = f"집중 추적 용병: {p_name} (전투 종료 시 누적 경험치 자동 집계)"
                    chips.append(
                        (
                            txt,
                            _pill_style("#4ADE80", "rgba(6, 78, 59, 175)", "rgba(52, 211, 153, 195)"),
                            tip,
                        )
                    )
            elif key == "total_exp":
                chips.append(
                    (
                        f"총 {format_korean_unit(snap.total_exp, signed=True)} EXP",
                        _pill_style("#86EFAC", "rgba(20, 83, 45, 130)", "rgba(74, 222, 128, 140)"),
                        f"전체 파티 누적 경험치: +{snap.total_exp:,} EXP",
                    )
                )
            elif key == "exp_per_hour":
                chips.append(
                    (
                        f"{format_korean_unit(snap.exp_per_hour, signed=True)} EXP/h",
                        _pill_style("#38BDF8", "rgba(12, 74, 110, 145)", "rgba(56, 189, 248, 155)"),
                        f"시간당 전체 경험치: {snap.exp_per_hour:,.0f} EXP/h",
                    )
                )
            elif key == "total_revenue":
                chips.append(
                    (
                        f"수익 {format_korean_unit(snap.total_revenue)} 냥",
                        _pill_style("#FACC15", "rgba(113, 63, 18, 130)", "rgba(250, 204, 21, 160)"),
                        f"누적 수익: {snap.total_revenue:,} 냥 (금전 {snap.total_gold:,} + 아이템 {snap.total_drop_value:,})",
                    )
                )
            elif key == "revenue_per_hour":
                chips.append(
                    (
                        f"{format_korean_unit(snap.revenue_per_hour)} 냥/h",
                        _pill_style("#FDE047", "rgba(113, 63, 18, 100)", "rgba(234, 179, 8, 135)"),
                        f"시간당 수익: {snap.revenue_per_hour:,.0f} 냥/h",
                    )
                )
            elif key == "battle_count":
                chips.append(
                    (
                        f"전투 {snap.battle_count:,} · 처치 {snap.kill_count:,}",
                        _pill_style("#C4B5FD", "rgba(49, 46, 129, 130)", "rgba(139, 92, 246, 145)"),
                        f"완료 전투 {snap.battle_count:,}회 · 몬스터 처치 {snap.kill_count:,}마리",
                    )
                )
            elif key == "satiety":
                style = (
                    _pill_style("#FCA5A5", "rgba(127, 29, 29, 175)", "rgba(248, 113, 113, 210)")
                    if low_sat
                    else _pill_style("#7DD3FC", "rgba(30, 41, 59, 200)", "rgba(56, 189, 248, 120)", bold=False)
                )
                chips.append((sat_mini, style, "현재 캐릭터 포만감"))
            elif key == "map_info" and fmap is not None:
                if stalls and fmap.total_monsters == 0:
                    m_txt = f"유저 {fmap.player_count} · 좌판 {len(stalls)}"
                else:
                    m_txt = f"유저 {fmap.player_count} · 몹 {fmap.total_monsters}"
                chips.append(
                    (
                        m_txt,
                        _pill_style("#CBD5E1", "rgba(30, 41, 59, 195)", "rgba(100, 116, 139, 120)", bold=False),
                        "현재 필드 주변 유저·몬스터·좌판 수",
                    )
                )
            elif key == "mouse_clip":
                if not self._mouse_clip.enabled:
                    mc_txt, mc_style = "가두기 OFF", _pill_style("#94A3B8", "rgba(30, 41, 59, 180)", "rgba(71, 85, 105, 110)", bold=False)
                elif self._mouse_clip.is_clipped:
                    mc_txt, mc_style = "마우스 가둠", _pill_style("#4ADE80", "rgba(20, 83, 45, 150)", "rgba(74, 222, 128, 170)")
                elif self._mouse_clip.in_battle:
                    mc_txt, mc_style = "전투 중", _pill_style("#FBBF24", "rgba(113, 63, 18, 130)", "rgba(251, 191, 36, 155)")
                else:
                    mc_txt, mc_style = "필드 대기", _pill_style("#94A3B8", "rgba(30, 41, 59, 180)", "rgba(71, 85, 105, 110)", bold=False)
                chips.append((mc_txt, mc_style, "전투 마우스 가두기 상태 (F11 즉시 해제)"))
            elif key == "top_unit" and snap.unit_exp:
                top = max(snap.unit_exp, key=lambda u: u.total_exp)
                short_name = _clean_unit_name(top.unit_name)
                chips.append(
                    (
                        f"{short_name} {format_korean_unit(top.total_exp, signed=True)}",
                        _pill_style("#A3E635", "rgba(54, 83, 20, 135)", "rgba(163, 230, 53, 150)"),
                        f"가장 많은 경험치를 획득한 용병: {top.unit_name} (+{top.total_exp:,} EXP)",
                    )
                )

        if not chips:
            chips.append(
                (
                    f"⏱ {elapsed_str}{afk_tag}",
                    _pill_style("#F8FAFC", "rgba(30, 41, 59, 210)", "rgba(100, 116, 139, 140)"),
                    "사냥 측정 시간",
                )
            )
        return chips

    def _update_mini_hud_chips(self, chips: list[tuple[str, str, str]]) -> None:
        """Render Mini HUD chips cleanly by reusing QLabel pills without layout flicker."""
        plain = " | ".join(txt for txt, _st, _tip in chips)
        self._mini_summary_label.setText(plain)

        sig = tuple((txt, st) for txt, st, _tip in chips)
        if sig == self._last_mini_chip_sig:
            return
        prev_count = self._last_mini_chip_count
        self._last_mini_chip_sig = sig
        self._last_mini_chip_count = len(chips)

        # Grow chip pool if needed
        while len(self._mini_chip_labels) < len(chips):
            lbl = QLabel()
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._mini_chips_layout.addWidget(lbl)
            self._mini_chip_labels.append(lbl)

        for idx, lbl in enumerate(self._mini_chip_labels):
            if idx < len(chips):
                txt, style, tip = chips[idx]
                if lbl.text() != txt:
                    lbl.setText(txt)
                if lbl.styleSheet() != style:
                    lbl.setStyleSheet(style)
                lbl.setToolTip(tip)
                if not lbl.isVisible():
                    lbl.setVisible(True)
            else:
                if lbl.isVisible():
                    lbl.setVisible(False)

        if self._mini_hud_mode and not self._in_mini_layout_sync:
            if prev_count != len(chips) and self._config.overlay.mini_width <= 0:
                self._adjust_mini_hud_width()
            else:
                self._sync_mini_hud_height()

    def _format_mini_hud_line(
        self,
        snap: Any,
        elapsed_str: str,
        sat_mini: str,
        fmap: Any,
        stalls: tuple[Any, ...],
    ) -> str:
        """Return plain summary text matching the active Mini HUD chips."""
        chips = self._build_mini_hud_chips(snap, elapsed_str, sat_mini, fmap, stalls)
        return " | ".join(txt for txt, _st, _tip in chips)

    def _edit_map_and_monster_names(self) -> None:
        snap = self._analytics.snapshot()
        fmap = snap.field_map
        if fmap is None:
            QMessageBox.information(
                self,
                "맵 정보 대기 중",
                "필드 이동 후 현재 맵과 몬스터가 표시되면 이름을 등록할 수 있습니다.",
            )
            return
        monster_ids = [kid for kid, _nm, _cnt in fmap.monster_counts]
        dlg = MapDictDialog(
            map_id=fmap.map_id,
            monster_ids=monster_ids,
            parent=self,
        )
        if dlg.exec() == MapDictDialog.DialogCode.Accepted:
            self._gersang_dict = dlg.updated_dict
            self._refresh_analytics_views()

    def _on_frame_received(self, frame: ReassembledFrame) -> None:
        # Silently retain recent frames for optional 1-click "패킷 저장"
        self._captured_records.append(CaptureRecord.from_frame(frame))

    def _open_online_time_menu(self) -> None:
        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background-color: #0F172A; color: #F1F5F9; border: 1px solid #475569; }"
            "QMenu::item { padding: 5px 14px; }"
            "QMenu::item:selected { background-color: #0284C7; color: #FFFFFF; }"
        )
        act_now = menu.addAction("지금 시각부터 다시 측정 (0분)")
        act_proc = menu.addAction("Gersang.exe 실행 시각으로 복원")
        chosen = menu.exec(self._btn_online_time.mapToGlobal(QPoint(0, self._btn_online_time.height())))
        if chosen == act_now:
            self._online_tracker.reset_to_now()
            self._refresh_online_time_ui()
        elif chosen == act_proc:
            self._online_tracker.reset_to_process_start()
            self._refresh_online_time_ui()

    def _refresh_online_time_ui(self) -> None:
        login_info = self._controller.last_login_info
        if login_info is not None and login_info != self._seen_login_info:
            self._seen_login_info = login_info
            self._online_tracker.on_character_login(login_info[0], login_info[1])

        snap = self._online_tracker.snapshot()
        if snap.is_connected:
            self._btn_online_time.setText(f"🕒 {snap.formatted_short}")
            self._btn_online_time.setStyleSheet(
                "QPushButton { background-color: rgba(12, 74, 110, 165); border: 1px solid rgba(56, 189, 248, 165); "
                "color: #7DD3FC; font-weight: bold; font-size: 11px; padding: 2px 7px; border-radius: 5px; }"
                "QPushButton:hover { background-color: rgba(14, 116, 144, 215); color: #E0F2FE; }"
            )
        else:
            self._btn_online_time.setText("🕒 미접속")
            self._btn_online_time.setStyleSheet(
                "QPushButton { background-color: rgba(30, 41, 59, 185); border: 1px solid rgba(71, 85, 105, 125); "
                "color: #94A3B8; font-size: 11px; padding: 2px 7px; border-radius: 5px; }"
                "QPushButton:hover { background-color: rgba(51, 65, 85, 220); color: #E2E8F0; }"
            )
        self._btn_online_time.setToolTip(snap.tooltip_text)

    def _refresh_analytics_views(self) -> None:
        self._refresh_online_time_ui()
        # Evaluate AFK auto-pause on every tick
        was_afk = self._analytics.is_afk_paused
        now_afk = self._analytics.check_afk()
        if was_afk != now_afk:
            self._sync_hunt_buttons()

        snap = self._analytics.snapshot()

        sec = int(snap.elapsed_sec)
        hh, rem = divmod(sec, 3600)
        mm, ss = divmod(rem, 60)
        elapsed_str = f"{hh:02d}:{mm:02d}:{ss:02d}"
        self._lbl_elapsed.setText(elapsed_str)
        self._lbl_total_rev.setText(f"{format_korean_unit(snap.total_revenue)} 냥")
        self._lbl_total_rev.setToolTip(f"정확한 누적 수익: {snap.total_revenue:,} 냥")
        self._lbl_rev_hr.setText(f"{format_korean_unit(snap.revenue_per_hour)} 냥/h")
        self._lbl_rev_hr.setToolTip(f"정확한 시간당 수익: {snap.revenue_per_hour:,.0f} 냥/h")
        self._lbl_total_exp.setText(f"{format_korean_unit(snap.total_exp, signed=True)} EXP")
        self._lbl_total_exp.setToolTip(f"정확한 총 경험치: +{snap.total_exp:,} EXP")

        # Update Satiety Badge
        sat = snap.current_satiety
        sat_thresh = self._config.overlay.satiety_alert_threshold
        if sat is None:
            self._lbl_satiety.setText("포만감: -")
            self._lbl_satiety.setStyleSheet("color: #94A3B8; font-size: 11px;")
            sat_mini = "포만감 -"
        elif sat_thresh > 0 and sat <= sat_thresh:
            self._lbl_satiety.setText(f"⚠ 포만감 부족: {sat:,}")
            self._lbl_satiety.setStyleSheet("color: #F87171; font-weight: bold; font-size: 11px;")
            sat_mini = f"⚠포만감 {sat:,}"
        else:
            self._lbl_satiety.setText(f"포만감: {sat:,}")
            self._lbl_satiety.setStyleSheet("color: #38BDF8; font-weight: bold; font-size: 11px;")
            sat_mini = f"포만감 {sat:,}"

        # Update Live Field Map HUD (players, pre-battle monsters, & bazaar stalls)
        fmap = snap.field_map
        stalls = snap.bazaar_stalls
        if fmap is not None:
            map_label = self._gersang_dict.get("maps", {}).get(str(fmap.map_id)) or f"맵 #{fmap.map_id}"
            monster_dict = self._gersang_dict.get("monsters", {})
            parts = [map_label, f"주변 유저 {fmap.player_count}명"]
            if stalls:
                sell_n = sum(1 for s in stalls if s.shop_type == "sell")
                buy_n = sum(1 for s in stalls if s.shop_type == "buy")
                parts.append(f"좌판 {len(stalls)}개 (판매 {sell_n} · 구매 {buy_n})")
            if fmap.total_monsters > 0:
                top_mobs = ", ".join(
                    f"{monster_dict.get(str(kid), name)} ×{cnt}"
                    for kid, name, cnt in fmap.monster_counts[:4]
                )
                mob_part = f" ({top_mobs})" if top_mobs else ""
                parts.append(f"몬스터 {fmap.total_monsters}마리{mob_part}")
            self._lbl_map_hud.setText(" · ".join(parts))
            if stalls and fmap.total_monsters == 0:
                map_mini = f" | 유저 {fmap.player_count} · 좌판 {len(stalls)}"
            else:
                map_mini = f" | 유저 {fmap.player_count} · 몹 {fmap.total_monsters}"
        else:
            map_mini = ""

        # Update 저잣거리 (Bazaar) Table
        self._refresh_bazaar_table(stalls, snap.bazaar_map_id)

        # Update Ultra-Slim Mini HUD color-coded chips based on user-selected fields
        mini_chips = self._build_mini_hud_chips(snap, elapsed_str, sat_mini, fmap, stalls)
        self._update_mini_hud_chips(mini_chips)

        if snap.last_event_at is not None:
            last_str = datetime.datetime.fromtimestamp(snap.last_event_at).strftime("%H:%M:%S")
            live_txt = f"최근 수신 {last_str}"
        else:
            live_txt = "수신 대기"

        # Update integrated KPI card sub-metrics
        self._lbl_elapsed_sub.setText(f"전투 {snap.battle_count:,}회 · 처치 {snap.kill_count:,}마리")
        self._lbl_total_exp_sub.setText(f"시간당 {format_korean_unit(snap.exp_per_hour, signed=True)} EXP/h")
        self._lbl_total_rev_sub.setText(
            f"금전 {format_korean_unit(snap.total_gold)} + 아이템 {format_korean_unit(snap.total_drop_value)}"
        )
        self._lbl_rev_hr_sub.setText(live_txt)

        self._lbl_hunt_detail.setText(
            f"{live_txt} · 전투 {snap.battle_count:,}회 · 처치 {snap.kill_count:,}마리 | "
            f"금전 {format_korean_unit(snap.total_gold)}냥 + 아이템 {format_korean_unit(snap.total_drop_value)}냥 | "
            f"시간당 {format_korean_unit(snap.exp_per_hour)} EXP/h"
        )

        # Update Pinned Mercenary (★ 추적 용병) quick selector & highlight banner
        safe_hours = max(1.0, snap.elapsed_sec) / 3600.0
        self._sync_pin_unit_combo_items(snap.unit_exp)
        pinned_target = self._config.overlay.pinned_unit_name.strip()
        p_name, p_unit = self._resolve_pinned_unit(snap)
        if pinned_target and p_name:
            if p_unit is not None:
                p_hr = p_unit.total_exp / safe_hours
                self._lbl_pinned_unit_banner.setText(
                    f"★ {p_name} 누적 EXP: {format_korean_unit(p_unit.total_exp, signed=True)}  "
                    f"|  시간당 {format_korean_unit(p_hr, signed=True)}/h  "
                    f"|  직전 {format_korean_unit(p_unit.last_gain, signed=True)}"
                )
                self._lbl_pinned_unit_banner.setToolTip(
                    f"{p_unit.unit_name}\n누적: +{p_unit.total_exp:,} EXP\n시간당: +{p_hr:,.0f} EXP/h"
                )
            else:
                self._lbl_pinned_unit_banner.setText(
                    f"★ {p_name} 누적 EXP: +0  (전투 종료 시 자동 집계)"
                )
                self._lbl_pinned_unit_banner.setToolTip(
                    f"'{p_name}' 이름이 포함된 용병의 경험치가 수신되면 즉시 집계됩니다."
                )
            self._lbl_pinned_unit_banner.setVisible(True)
        else:
            self._lbl_pinned_unit_banner.setVisible(False)

        # Update Per-Unit (Main + Mercenary) EXP table (preserve scroll & highlight pinned row)
        prev_unit_row = self._unit_exp_table.currentRow()
        prev_unit_scroll = self._unit_exp_table.verticalScrollBar().value()
        self._unit_exp_table.setRowCount(len(snap.unit_exp))
        for r, unit in enumerate(snap.unit_exp):
            unit_hr = unit.total_exp / safe_hours
            is_pinned_row = p_unit is not None and unit.unit_name == p_unit.unit_name and bool(pinned_target)
            display_name = f"★ {unit.unit_name}" if is_pinned_row else unit.unit_name
            name_item = QTableWidgetItem(display_name)
            name_item.setData(Qt.ItemDataRole.UserRole, unit.unit_name)
            name_item.setToolTip("더블클릭하여 이 용병을 ★집중 추적 용병으로 지정/해제")

            exp_item = QTableWidgetItem(format_korean_unit(unit.total_exp, signed=True))
            exp_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            exp_item.setToolTip(f"+{unit.total_exp:,} EXP")
            exp_item.setForeground(QColor("#4ADE80"))

            hr_item = QTableWidgetItem(f"{format_korean_unit(unit_hr)} /h")
            hr_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            hr_item.setForeground(QColor("#38BDF8"))
            hr_item.setToolTip(f"{unit_hr:,.0f} EXP/h")

            last_item = QTableWidgetItem(format_korean_unit(unit.last_gain, signed=True))
            last_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            last_item.setForeground(QColor("#CBD5E1"))
            last_item.setToolTip(f"+{unit.last_gain:,} EXP")

            row_items = (name_item, exp_item, hr_item, last_item)
            if is_pinned_row:
                name_item.setForeground(QColor("#4ADE80"))
                highlight_bg = QColor(16, 185, 129, 55)
                for it in row_items:
                    it.setBackground(highlight_bg)

            for c_idx, it in enumerate(row_items):
                self._unit_exp_table.setItem(r, c_idx, it)
        if 0 <= prev_unit_row < len(snap.unit_exp):
            self._unit_exp_table.setCurrentCell(prev_unit_row, 0)
        self._unit_exp_table.verticalScrollBar().setValue(prev_unit_scroll)

        # Update Drop table (preserve current selection & scroll cleanly)
        prev_drop_row = self._drop_table.currentRow()
        prev_drop_scroll = self._drop_table.verticalScrollBar().value()
        self._drop_table.setRowCount(len(snap.drops))
        for r, drop in enumerate(snap.drops):
            name_item = QTableWidgetItem(drop.item_name)
            name_item.setData(Qt.ItemDataRole.UserRole, drop.item_id)
            if drop.item_id > 0:
                name_item.setToolTip(f"ITEM#{drop.item_id} (더블클릭하여 이름·상재가/육의전가 설정)")
            self._drop_table.setItem(r, 0, name_item)
            cnt_item = QTableWidgetItem(f"{drop.count:,}")
            cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self._drop_table.setItem(r, 1, cnt_item)

            src_item = QTableWidgetItem(drop.price_source)
            src_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if drop.price_source == "육의전가":
                src_item.setForeground(QColor("#FACC15"))
            else:
                src_item.setForeground(QColor("#94A3B8"))
            self._drop_table.setItem(r, 2, src_item)

            if drop.unit_price > 0:
                unit_item = QTableWidgetItem(f"{format_korean_unit(drop.unit_price)} 냥")
                unit_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                unit_item.setToolTip(f"{drop.unit_price:,} 냥")
                val_item = QTableWidgetItem(f"{format_korean_unit(drop.total_value)} 냥")
                val_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                val_item.setToolTip(f"{drop.total_value:,} 냥")
                val_item.setForeground(QColor("#FACC15"))
            else:
                unit_item = QTableWidgetItem("미등록")
                unit_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                unit_item.setForeground(QColor("#FBBF24"))
                unit_item.setToolTip("더블클릭하여 상재가 또는 육의전가를 등록하면 누적 수익에 즉시 합산됩니다")
                val_item = QTableWidgetItem("더블클릭")
                val_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                val_item.setForeground(QColor("#94A3B8"))
            self._drop_table.setItem(r, 3, unit_item)
            self._drop_table.setItem(r, 4, val_item)
        if 0 <= prev_drop_row < len(snap.drops):
            self._drop_table.setCurrentCell(prev_drop_row, 0)
        self._drop_table.verticalScrollBar().setValue(prev_drop_scroll)

        # Update Market table (preserve selection & scroll + resolve Korean names + type/sort)
        prev_mkt_row = self._market_table.currentRow()
        prev_mkt_scroll = self._market_table.verticalScrollBar().value()
        market_query = self._market_filter_edit.text().strip().lower()
        market_type = str(self._market_type_combo.currentData() or "all")
        market_sort = str(self._market_sort_combo.currentData() or "recent")
        filtered_market: list[tuple[Any, str, str]] = []
        for m in snap.market_items:
            is_shop = m.last_action == "shop"
            if market_type == "shop" and not is_shop:
                continue
            if market_type == "market" and is_shop:
                continue
            disp_name = (
                self._price_book.resolve_name(m.item_id, m.item_name)
                if m.item_id > 0
                else m.item_name
            )
            if market_query and market_query not in f"{disp_name} item#{m.item_id}".lower():
                continue
            action_kor = (
                "상재가"
                if is_shop
                else ("체결" if m.last_action == "sold" else "매물")
            )
            filtered_market.append((m, disp_name, action_kor))

        if market_sort == "min_asc":
            filtered_market.sort(key=lambda t: (t[0].min_price or t[0].latest_price))
        elif market_sort == "min_desc":
            filtered_market.sort(key=lambda t: (t[0].min_price or t[0].latest_price), reverse=True)
        elif market_sort == "name":
            filtered_market.sort(key=lambda t: t[1].lower())

        if snap.market_items:
            shop_cnt = sum(1 for m in snap.market_items if m.last_action == "shop")
            mkt_cnt = len(snap.market_items) - shop_cnt
            self._lbl_market_summary.setText(
                f"육의전 {mkt_cnt:,}종 · 상재가 {shop_cnt:,}종 (표시 {len(filtered_market):,}종)  |  "
                "행 더블클릭: 최저가로 수익 단가 적용"
            )
        else:
            self._lbl_market_summary.setText(
                "인게임 육의전에서 아이템을 검색하면 시세가 자동 기록됩니다 · 행 더블클릭으로 최저가 적용"
            )

        self._market_table.setRowCount(len(filtered_market))
        for r, (item, disp_name, action_kor) in enumerate(filtered_market):
            delta = item.price_delta
            if delta > 0:
                delta_str = f"▲ +{format_korean_unit(delta)} ({item.price_delta_pct:+.1f}%)"
                delta_color = QColor("#F87171")
            elif delta < 0:
                delta_str = f"▼ {format_korean_unit(delta)} ({item.price_delta_pct:+.1f}%)"
                delta_color = QColor("#60A5FA")
            else:
                delta_str = "-"
                delta_color = QColor("#94A3B8")

            m_name = QTableWidgetItem(disp_name)
            row_min_price = item.min_price if item.min_price > 0 else item.latest_price
            m_name.setData(Qt.ItemDataRole.UserRole, (item.item_id, row_min_price))
            if item.item_id > 0:
                m_name.setToolTip(f"ITEM#{item.item_id} (더블클릭하여 육의전 최저가 적용)")
            self._market_table.setItem(r, 0, m_name)

            min_item = QTableWidgetItem(f"{format_korean_unit(row_min_price)} 냥")
            min_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            min_item.setForeground(QColor("#FACC15") if action_kor != "상재가" else QColor("#38BDF8"))
            min_item.setToolTip(f"최저가: {row_min_price:,} 냥 (최근가: {item.latest_price:,} 냥)")
            self._market_table.setItem(r, 1, min_item)

            delta_item = QTableWidgetItem(delta_str)
            delta_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            delta_item.setForeground(delta_color)
            self._market_table.setItem(r, 2, delta_item)

            range_item = QTableWidgetItem(
                f"{format_korean_unit(item.latest_price)} ~ {format_korean_unit(item.max_price)}"
            )
            range_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            range_item.setForeground(QColor("#CBD5E1"))
            range_item.setToolTip(f"최저 {item.min_price:,} / 최근 {item.latest_price:,} / 최고 {item.max_price:,} 냥")
            self._market_table.setItem(r, 3, range_item)

            act_item = QTableWidgetItem(action_kor)
            act_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            act_item.setForeground(
                QColor("#38BDF8") if action_kor == "상재가" else QColor("#FACC15")
            )
            self._market_table.setItem(r, 4, act_item)

            obs_item = QTableWidgetItem(str(item.observations))
            obs_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            obs_item.setForeground(QColor("#94A3B8"))
            self._market_table.setItem(r, 5, obs_item)
        if 0 <= prev_mkt_row < len(filtered_market):
            self._market_table.setCurrentCell(prev_mkt_row, 0)
        self._market_table.verticalScrollBar().setValue(prev_mkt_scroll)

    def closeEvent(self, event: Any) -> None:
        self._ui_timer.stop()
        self._clip_timer.stop()
        self._reconnect_timer.stop()
        # Only auto-save if an active (running or paused) session hasn't been finalized yet
        if self._analytics.session_state in ("running", "paused"):
            if self._analytics.stop_hunting():
                self._save_current_hunting_session(force_update=False)
        self._mouse_clip.shutdown()
        self._field_overlay.shutdown()
        self._launcher_tab.shutdown()
        self._controller.stop()
        self._unregister_global_hotkeys()

        # Persist normal overlay geometry & independent Mini HUD position
        if self._mini_hud_mode:
            self._config.overlay.mini_x = self.x()
            self._config.overlay.mini_y = self.y()
        geo = self._normal_geometry if (self._mini_hud_mode and self._normal_geometry is not None) else self.geometry()
        self._config.overlay.x = geo.x()
        self._config.overlay.y = geo.y()
        self._config.overlay.width = geo.width()
        self._config.overlay.height = geo.height()
        self._config.overlay.click_through = False  # Always start clickable next launch
        try:
            save_app_config(self._config, self._config_path)
        except Exception as exc:
            logger.warning("Failed to save config.json on exit: %s", exc)

        self._db.close()
        if self._tray_icon is not None:
            self._tray_icon.hide()
        event.accept()


def launch_overlay_app(config_path: Path = DEFAULT_CONFIG_PATH) -> int:
    """Start the PyQt6 Overlay GUI application."""
    from core.config import load_app_config

    # Suppress harmless Windows monitor ICC profile description warnings in Qt6
    os.environ.setdefault("QT_LOGGING_RULES", "qt.gui.icc.warning=false")

    # Required by Qt WebEngine before QApplication creation
    if os.environ.get("QT_QPA_PLATFORM") != "offscreen" and QApplication.instance() is None:
        QCoreApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts, True)

    app = QApplication.instance() or QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(True)

    config = load_app_config(config_path)
    window = OverlayWindow(config=config, config_path=config_path)
    window.show()
    return app.exec()
