"""Click-through transparent viewport overlay highlighting attackable field monsters.

Strictly passive & read-only:
- Reads only passive network packet state (`FieldRadarEvent` from `0x03F8` /
  `0x03F9` / `0x03FA` / `0x03EE` / `0x044C`).
- Never injects packets, never reads/writes game memory, and never simulates clicks.
- Uses `WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE` so all mouse clicks
  pass directly through the highlight rings to the Gersang game window.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import logging
import math
import os
import sys
import time
from typing import Any

from PyQt6.QtCore import QPointF, QRectF, Qt, QTimer
from PyQt6.QtGui import QBrush, QColor, QFont, QPainter, QPen, QPolygonF
from PyQt6.QtWidgets import QWidget

from core.events import FieldEntity, FieldRadarEvent

logger = logging.getLogger(__name__)

_GWL_EXSTYLE = -20
_WS_EX_LAYERED = 0x00080000
_WS_EX_TRANSPARENT = 0x00000020
_WS_EX_NOACTIVATE = 0x08000000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_GAME_PROC_TOKENS = ("gersang", "gertest")
_EXCLUDED_PROC_NAMES = {"run.exe", "gersangstation.exe", "python.exe", "pythonw.exe"}


@dataclass(slots=True)
class FieldOverlayCalibration:
    tile_w: int = 64
    tile_h: int = 32
    offset_x: int = 0
    offset_y: int = -24
    axis_mode: str = "iso_std"  # "iso_std", "iso_flip_x", "ortho"
    show_in_battle: bool = False
    only_last_hunted: bool = True
    battle_reveal_enabled: bool = False
    battle_reveal_sec: int = 5


def project_tile_to_viewport(
    target_x: int,
    target_y: int,
    self_x: int,
    self_y: int,
    viewport_w: int,
    viewport_h: int,
    cal: FieldOverlayCalibration,
) -> tuple[float, float]:
    """Project a field tile coordinate `(target_x, target_y)` onto viewport pixels."""
    scale = max(0.5, min(2.0, float(viewport_w) / 1024.0))
    cx = (viewport_w * 0.5) + (cal.offset_x * scale)
    cy = (viewport_h * 0.5) + (cal.offset_y * scale)

    dx = float(target_x - self_x)
    dy = float(target_y - self_y)
    half_w = float(cal.tile_w) * scale * 0.5
    half_h = float(cal.tile_h) * scale * 0.5

    if cal.axis_mode == "iso_flip_x":
        sx = cx + (dy - dx) * half_w
        sy = cy + (dx + dy) * half_h
    elif cal.axis_mode == "ortho":
        sx = cx + dx * half_w
        sy = cy + dy * half_h
    else:  # "iso_std"
        sx = cx + (dx - dy) * half_w
        sy = cy + (dx + dy) * half_h
    return sx, sy


class _GameViewportLocator:
    """Locate the active Gersang game client viewport rectangle via Win32 user32."""

    def __init__(self) -> None:
        self._own_pid = os.getpid()
        self._pid_cache: dict[int, tuple[str, float]] = {}
        self._user32 = None
        self._kernel32 = None
        if sys.platform == "win32":
            self._init_win32()

    def _init_win32(self) -> None:
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        user32.EnumWindows.argtypes = [self._enum_proc_type, wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.IsIconic.restype = wintypes.BOOL
        user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.GetClientRect.restype = wintypes.BOOL
        user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
        user32.ClientToScreen.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        self._user32 = user32
        self._kernel32 = kernel32

    def _get_proc_name(self, pid: int) -> str:
        now = time.monotonic()
        cached = self._pid_cache.get(pid)
        if cached is not None and (now - cached[1]) < 8.0:
            return cached[0]
        name = ""
        if self._kernel32 is not None:
            try:
                from ctypes import wintypes

                handle = self._kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if handle:
                    try:
                        buf = ctypes.create_unicode_buffer(512)
                        size = wintypes.DWORD(len(buf))
                        if self._kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                            name = os.path.basename(buf.value)
                    finally:
                        self._kernel32.CloseHandle(handle)
            except Exception:
                pass
        self._pid_cache[pid] = (name, now)
        if len(self._pid_cache) > 128:
            self._pid_cache.clear()
        return name

    def find_viewport(self, target_process: str) -> tuple[int, int, int, int, bool] | None:
        """Return `(left, top, width, height, is_foreground)` for the active Gersang window."""
        if sys.platform != "win32" or self._user32 is None:
            return None

        from ctypes import wintypes

        u32 = self._user32
        fg_hwnd = int(u32.GetForegroundWindow() or 0)
        fg_pid_dw = wintypes.DWORD(0)
        if fg_hwnd:
            u32.GetWindowThreadProcessId(fg_hwnd, ctypes.byref(fg_pid_dw))
        fg_pid = int(fg_pid_dw.value)
        target_low = (target_process or "Gersang.exe").strip().lower()
        target_stem = target_low.removesuffix(".exe")

        found: list[tuple[int, int, int, int, bool]] = []

        def _cb(hwnd: int, _lp: int) -> bool:
            try:
                if not u32.IsWindowVisible(hwnd) or u32.IsIconic(hwnd):
                    return True
                pid_dw = wintypes.DWORD(0)
                u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_dw))
                pid = int(pid_dw.value)
                if pid <= 0 or pid == self._own_pid:
                    return True
                pname = self._get_proc_name(pid).lower()
                if not pname or pname in _EXCLUDED_PROC_NAMES:
                    return True
                if not (
                    pname == target_low
                    or (target_stem and target_stem in pname)
                    or any(tok in pname for tok in _GAME_PROC_TOKENS)
                ):
                    return True

                crect = wintypes.RECT()
                if not u32.GetClientRect(hwnd, ctypes.byref(crect)):
                    return True
                w = int(crect.right - crect.left)
                h = int(crect.bottom - crect.top)
                if w < 320 or h < 240:
                    return True
                pt = wintypes.POINT(0, 0)
                if not u32.ClientToScreen(hwnd, ctypes.byref(pt)):
                    return True
                is_fg = (int(hwnd) == fg_hwnd) or (fg_pid == self._own_pid)
                found.append((int(pt.x), int(pt.y), w, h, is_fg))
            except Exception:
                pass
            return True

        cb = self._enum_proc_type(_cb)
        u32.EnumWindows(cb, 0)
        if not found:
            return None
        # Prefer the foreground game window if multiple clients are open
        for item in found:
            if item[4]:
                return item
        return found[0]


class FieldMonsterOverlayWindow(QWidget):
    """Transparent, click-through overlay anchored over Gersang's client viewport."""

    def __init__(
        self,
        *,
        target_process: str = "Gersang.exe",
        calibration: FieldOverlayCalibration | None = None,
        enabled: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._target_process = target_process or "Gersang.exe"
        self._cal = calibration or FieldOverlayCalibration()
        self._enabled = bool(enabled)
        self._in_battle = False
        self._battle_started_at: float | None = None
        self._radar: FieldRadarEvent | None = None
        self._locator = _GameViewportLocator()
        self._win32_style_applied = False

        self.setWindowTitle("Gersang Field Monster Overlay")
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
            | Qt.WindowType.WindowTransparentForInput
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        self._sync_timer = QTimer(self)
        self._sync_timer.setInterval(120)
        self._sync_timer.timeout.connect(self._on_sync_tick)
        if self._enabled and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            self._sync_timer.start()

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def calibration(self) -> FieldOverlayCalibration:
        return self._cal

    def set_target_process(self, target_process: str) -> None:
        self._target_process = target_process or "Gersang.exe"

    def set_calibration(self, calibration: FieldOverlayCalibration) -> None:
        self._cal = calibration
        if self.isVisible():
            self.update()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = bool(enabled)
        if not self._enabled:
            self._sync_timer.stop()
            self.hide()
            return
        if os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            self._sync_timer.start()
            self._on_sync_tick()

    def _should_display_now(self, now_mono: float | None = None) -> bool:
        """Return True if overlay should be visible right now (handles battle X-second reveal)."""
        if not self._enabled:
            return False
        if not self._in_battle:
            return True
        if not self._cal.battle_reveal_enabled:
            return False
        if self._battle_started_at is None:
            return False
        now = time.monotonic() if now_mono is None else float(now_mono)
        return (now - self._battle_started_at) >= float(max(0, self._cal.battle_reveal_sec))

    def set_in_battle(self, in_battle: bool, *, now_mono: float | None = None) -> None:
        new_state = bool(in_battle)
        was_in_battle = self._in_battle
        self._in_battle = new_state
        if new_state and not was_in_battle:
            self._battle_started_at = time.monotonic() if now_mono is None else float(now_mono)
        elif not new_state:
            self._battle_started_at = None

        if not self._should_display_now(now_mono=now_mono):
            if self.isVisible():
                self.hide()
        elif os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            self._on_sync_tick()

    def update_radar(self, event: FieldRadarEvent, *, now_mono: float | None = None) -> None:
        """Continuously track outside-field monsters even while in battle; reveal after X sec or on return."""
        was_in_battle = self._in_battle
        self._radar = event
        new_in_battle = bool(event.in_battle)
        self._in_battle = new_in_battle
        if new_in_battle and not was_in_battle:
            self._battle_started_at = time.monotonic() if now_mono is None else float(now_mono)
        elif not new_in_battle:
            self._battle_started_at = None

        if not self._enabled:
            return
        if not self._should_display_now(now_mono=now_mono):
            if self.isVisible():
                self.hide()
            return
        if not self.isVisible() and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            self._on_sync_tick()
        elif self.isVisible():
            self.update()

    def _apply_win32_click_through(self) -> None:
        if sys.platform != "win32" or os.environ.get("QT_QPA_PLATFORM") == "offscreen":
            return
        try:
            hwnd = int(self.winId())
            user32 = ctypes.windll.user32
            style = user32.GetWindowLongW(hwnd, _GWL_EXSTYLE)
            user32.SetWindowLongW(
                hwnd,
                _GWL_EXSTYLE,
                style | _WS_EX_LAYERED | _WS_EX_TRANSPARENT | _WS_EX_NOACTIVATE,
            )
            self._win32_style_applied = True
        except Exception as exc:
            logger.debug("Failed to apply WS_EX_TRANSPARENT on FieldMonsterOverlayWindow: %s", exc)

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if not self._win32_style_applied:
            self._apply_win32_click_through()

    def _on_sync_tick(self) -> None:
        if not self._should_display_now():
            if self.isVisible():
                self.hide()
            return
        vp = self._locator.find_viewport(self._target_process)
        if vp is None:
            if self.isVisible():
                self.hide()
            return
        left, top, width, height, is_fg = vp
        if not is_fg:
            if self.isVisible():
                self.hide()
            return
        if (
            self.x() != left
            or self.y() != top
            or self.width() != width
            or self.height() != height
        ):
            self.setGeometry(left, top, width, height)
        if not self.isVisible():
            self.show()
            self._apply_win32_click_through()
        self.update()

    def _matching_monsters(self, radar: FieldRadarEvent) -> list[FieldEntity]:
        """Filter radar monsters according to `only_last_hunted` setting."""
        if self._cal.only_last_hunted:
            target_kind = radar.last_hunted_kind
            if target_kind <= 0:
                return []
            return [m for m in radar.monsters if m.kind == target_kind]
        return list(radar.monsters)

    def _compute_visible_markers(
        self,
    ) -> tuple[list[tuple[FieldEntity, float, float, bool]], list[tuple[FieldEntity, float, float]]]:
        """Compute `(on_screen_markers, off_screen_arrows)` for testing and painting."""
        radar = self._radar
        if radar is None or radar.self_x is None or radar.self_y is None:
            return [], []

        w = max(1, self.width())
        h = max(1, self.height())
        on_screen: list[tuple[FieldEntity, float, float, bool]] = []
        off_screen: list[tuple[FieldEntity, float, float]] = []

        for m in self._matching_monsters(radar):
            if m.in_battle and not self._cal.show_in_battle:
                continue
            sx, sy = project_tile_to_viewport(
                m.x, m.y, radar.self_x, radar.self_y, w, h, self._cal
            )
            if -20.0 <= sx <= w + 20.0 and -20.0 <= sy <= h + 20.0:
                on_screen.append((m, sx, sy, not m.in_battle))
            elif not m.in_battle:
                dist = abs(m.x - radar.self_x) + abs(m.y - radar.self_y)
                if dist <= 32:
                    off_screen.append((m, sx, sy))
        return on_screen, off_screen

    def paintEvent(self, _event: Any) -> None:
        if not self._should_display_now():
            return

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = self.width()
        h = self.height()
        radar = self._radar
        now_ts = time.time()

        # 1) Compact non-intrusive status badge at top-left of game viewport
        if radar is None:
            badge_txt = "🎯 몹표시 활성 · 패킷 수신 대기"
            badge_col = QColor("#94A3B8")
        elif self._cal.only_last_hunted and radar.last_hunted_kind <= 0:
            badge_txt = "🎯 직전 사냥 몹 대기 (1회 전투 후 해당 몬스터만 표시)"
            badge_col = QColor("#FACC15")
        elif radar.self_x is None or radar.self_y is None:
            matched = self._matching_monsters(radar)
            avail_cnt = sum(1 for m in matched if not m.in_battle)
            badge_txt = f"🎯 몹표시 대기 (1회 이동/전투 시 좌표 동기화 · 주변 {avail_cnt}마리)"
            badge_col = QColor("#FACC15")
        else:
            matched = self._matching_monsters(radar)
            avail_cnt = sum(1 for m in matched if not m.in_battle)
            busy_cnt = len(matched) - avail_cnt
            target_prefix = (
                f"[{radar.last_hunted_name or f'MON#{radar.last_hunted_kind}'}] "
                if self._cal.only_last_hunted
                else ""
            )
            if self._in_battle and self._battle_started_at is not None:
                elap = int(max(0.0, time.monotonic() - self._battle_started_at))
                badge_txt = f"🎯 전투중 미리보기 ({elap}초) · {target_prefix}전투가능 {avail_cnt}"
                badge_col = QColor("#38BDF8")
            else:
                badge_txt = f"🎯 {target_prefix}전투가능 {avail_cnt}  ·  전투중 {busy_cnt}  ({radar.self_x},{radar.self_y})"
                badge_col = QColor("#4ADE80") if avail_cnt > 0 else QColor("#94A3B8")

        font_badge = QFont("Malgun Gothic", 9, QFont.Weight.Bold)
        painter.setFont(font_badge)
        fm = painter.fontMetrics()
        bw = fm.horizontalAdvance(badge_txt) + 18
        bh = 22
        badge_rect = QRectF(10, 10, bw, bh)
        painter.setPen(QPen(QColor(71, 85, 105, 175), 1))
        painter.setBrush(QBrush(QColor(11, 18, 32, 180)))
        painter.drawRoundedRect(badge_rect, 6, 6)
        painter.setPen(badge_col)
        painter.drawText(badge_rect, Qt.AlignmentFlag.AlignCenter, badge_txt)

        if radar is None or radar.self_x is None or radar.self_y is None:
            painter.end()
            return

        on_screen, off_screen = self._compute_visible_markers()
        pulse = 0.5 + 0.5 * math.sin(time.monotonic() * 8.0)

        label_font = QFont("Malgun Gothic", 8, QFont.Weight.Bold)
        painter.setFont(label_font)

        # 2) On-screen markers (hollow rings so monster sprite stays 100% visible & clickable)
        for m, sx, sy, attackable in on_screen:
            if not attackable:
                # Dim gray X for in-battle monsters (only drawn if show_in_battle=True)
                painter.setPen(QPen(QColor(148, 163, 184, 130), 2))
                r_x = 9.0
                painter.drawLine(QPointF(sx - r_x, sy - r_x), QPointF(sx + r_x, sy + r_x))
                painter.drawLine(QPointF(sx - r_x, sy + r_x), QPointF(sx + r_x, sy - r_x))
                continue

            is_fresh = m.spawned_at > 0 and (now_ts - m.spawned_at) <= 4.0
            base_r = 21.0 if is_fresh else 18.0
            ring_color = QColor("#FACC15") if is_fresh else QColor("#22C55E")

            # Subtle pulsing outer halo for freshly spawned monsters
            if is_fresh:
                halo_r = base_r + 3.0 + pulse * 6.0
                halo_col = QColor(250, 204, 21, int(150 * (1.0 - pulse * 0.5)))
                painter.setPen(QPen(halo_col, 2.0))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(sx, sy), halo_r, halo_r * 0.68)

            # Dark contrast backing ring
            painter.setPen(QPen(QColor(0, 0, 0, 170), 4.2))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(sx, sy), base_r, base_r * 0.68)

            # Main bright hollow ring
            painter.setPen(QPen(ring_color, 2.2))
            painter.drawEllipse(QPointF(sx, sy), base_r, base_r * 0.68)

            # Small exterior crosshair ticks (center stays completely clear)
            tick = 5.0
            painter.drawLine(QPointF(sx - base_r - tick, sy), QPointF(sx - base_r + 1, sy))
            painter.drawLine(QPointF(sx + base_r - 1, sy), QPointF(sx + base_r + tick, sy))

            # Compact tag above ring for NEW spawns or known monster names
            tag = "NEW" if is_fresh else (m.name if m.name and not m.name.startswith("MON#") and m.name != "몬스터" else "")
            if tag:
                tw = painter.fontMetrics().horizontalAdvance(tag) + 8
                tr = QRectF(sx - tw * 0.5, sy - base_r * 0.68 - 17, tw, 15)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QBrush(QColor(15, 23, 42, 185)))
                painter.drawRoundedRect(tr, 4, 4)
                painter.setPen(ring_color)
                painter.drawText(tr, Qt.AlignmentFlag.AlignCenter, tag)

        # 3) Off-screen directional edge chevrons for nearby attackable monsters
        cx, cy = w * 0.5, h * 0.5
        margin = 22.0
        for _m, sx, sy in off_screen[:12]:
            vx, vy = sx - cx, sy - cy
            if abs(vx) < 1e-3 and abs(vy) < 1e-3:
                continue
            scale_x = ((w * 0.5) - margin) / abs(vx) if abs(vx) > 1e-3 else 1e9
            scale_y = ((h * 0.5) - margin) / abs(vy) if abs(vy) > 1e-3 else 1e9
            t = min(scale_x, scale_y)
            ex = cx + vx * t
            ey = cy + vy * t
            ang = math.atan2(vy, vx)
            tip = QPointF(ex + math.cos(ang) * 7, ey + math.sin(ang) * 7)
            left_p = QPointF(ex + math.cos(ang + 2.4) * 7, ey + math.sin(ang + 2.4) * 7)
            right_p = QPointF(ex + math.cos(ang - 2.4) * 7, ey + math.sin(ang - 2.4) * 7)
            painter.setPen(QPen(QColor(0, 0, 0, 170), 1.5))
            painter.setBrush(QBrush(QColor(34, 197, 94, 210)))
            painter.drawPolygon(QPolygonF([tip, left_p, right_p]))

        painter.end()

    def shutdown(self) -> None:
        self._sync_timer.stop()
        self.hide()
        self.close()
