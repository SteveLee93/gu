"""Remember and automatically restore Gersang windowed-mode window positions.

Uses only standard Windows OS window-management APIs (`EnumWindows`,
`GetWindowRect`, `SetWindowPos`, `GetSystemMetrics`) — never touches game
memory or injects code into the game process.

Features:
- Multi-client aware: keys saved `(x, y)` coordinates by normalized client
  executable path (e.g., `c:\\akinteractive\\gersang\\gersang.exe`, plus `#2`
  if multiple windows share the exact same exe).
- Windowed-mode safe: ignores minimized, maximized, fullscreen, and tiny
  splash/helper windows so windowed coordinates are never corrupted.
- Startup stabilization: re-applies the saved position during the first few
  seconds if DirectDraw/DirectX re-centers the window right after launch.
- Virtual-screen bounds clamping: prevents moving a window off-screen if a
  secondary monitor was disconnected.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import logging
import os
import sys
import time
from typing import Callable, Protocol

logger = logging.getLogger(__name__)

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_GWL_STYLE = -16
_WS_CAPTION = 0x00C00000
_SWP_NOSIZE = 0x0001
_SWP_NOZORDER = 0x0004
_SWP_NOACTIVATE = 0x0010
_SM_XVIRTUALSCREEN = 76
_SM_YVIRTUALSCREEN = 77
_SM_CXVIRTUALSCREEN = 78
_SM_CYVIRTUALSCREEN = 79
_SM_CXSCREEN = 0
_SM_CYSCREEN = 1

_GAME_PROC_TOKENS = ("gersang", "gertest")
_EXCLUDED_PROC_NAMES = {"run.exe", "gersangstation.exe", "python.exe", "pythonw.exe"}
_GAME_TITLE_TOKENS = ("거상", "gersang")
_MIN_GAME_WINDOW_W = 320
_MIN_GAME_WINDOW_H = 240


@dataclass(frozen=True, slots=True)
class GameWindowInfo:
    hwnd: int
    pid: int
    process_name: str
    exe_path: str
    title: str
    x: int
    y: int
    width: int
    height: int
    is_minimized: bool = False
    is_maximized: bool = False
    is_fullscreen: bool = False


class WindowPositionBackend(Protocol):
    """Platform abstraction so GameWindowPositionManager can be unit-tested cleanly."""

    def list_game_windows(self, target_process: str) -> list[GameWindowInfo]: ...

    def move_window(self, hwnd: int, x: int, y: int) -> bool: ...

    def get_virtual_screen_bounds(self) -> tuple[int, int, int, int]: ...


class _Win32WindowPositionBackend:
    """Windows `user32` implementation with explicit 64-bit ctypes signatures."""

    def __init__(self) -> None:
        self._own_pid = os.getpid()
        self._pid_cache: dict[int, tuple[str, str, float]] = {}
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

        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL

        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.IsIconic.restype = wintypes.BOOL

        user32.IsZoomed.argtypes = [wintypes.HWND]
        user32.IsZoomed.restype = wintypes.BOOL

        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.GetWindowRect.restype = wintypes.BOOL

        user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.GetWindowLongW.restype = wintypes.LONG

        user32.SetWindowPos.argtypes = [
            wintypes.HWND,
            wintypes.HWND,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        user32.SetWindowPos.restype = wintypes.BOOL

        user32.GetSystemMetrics.argtypes = [ctypes.c_int]
        user32.GetSystemMetrics.restype = ctypes.c_int

        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD

        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int

        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int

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

    def _get_process_identity(self, pid: int) -> tuple[str, str]:
        now = time.monotonic()
        cached = self._pid_cache.get(pid)
        if cached is not None and (now - cached[2]) < 10.0:
            return cached[0], cached[1]

        proc_name = ""
        exe_path = ""

        if self._kernel32 is not None:
            try:
                from ctypes import wintypes

                handle = self._kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if handle:
                    try:
                        buf = ctypes.create_unicode_buffer(512)
                        size = wintypes.DWORD(len(buf))
                        if self._kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                            exe_path = buf.value
                            proc_name = os.path.basename(exe_path)
                    finally:
                        self._kernel32.CloseHandle(handle)
            except Exception:
                pass

        if not proc_name:
            try:
                import psutil

                p = psutil.Process(pid)
                proc_name = p.name() or ""
                if not exe_path:
                    exe_path = p.exe() or ""
            except Exception:
                pass

        self._pid_cache[pid] = (proc_name, exe_path, now)
        if len(self._pid_cache) > 128:
            self._pid_cache.clear()
        return proc_name, exe_path

    def get_virtual_screen_bounds(self) -> tuple[int, int, int, int]:
        if sys.platform != "win32" or self._user32 is None:
            return (0, 0, 1920, 1080)
        u32 = self._user32
        vx = int(u32.GetSystemMetrics(_SM_XVIRTUALSCREEN))
        vy = int(u32.GetSystemMetrics(_SM_YVIRTUALSCREEN))
        vw = int(u32.GetSystemMetrics(_SM_CXVIRTUALSCREEN))
        vh = int(u32.GetSystemMetrics(_SM_CYVIRTUALSCREEN))
        if vw <= 0 or vh <= 0:
            vw = int(u32.GetSystemMetrics(_SM_CXSCREEN)) or 1920
            vh = int(u32.GetSystemMetrics(_SM_CYSCREEN)) or 1080
            vx, vy = 0, 0
        return (vx, vy, vx + vw, vy + vh)

    def _matches_game(self, proc_name: str, title: str, target_process: str) -> bool:
        p_low = (proc_name or "").strip().lower()
        t_low = (title or "").strip().lower()
        if p_low in _EXCLUDED_PROC_NAMES:
            return False

        target_low = (target_process or "Gersang.exe").strip().lower()
        target_stem = target_low.removesuffix(".exe")

        if p_low:
            if p_low == target_low or (target_stem and target_stem in p_low):
                return True
            if any(tok in p_low for tok in _GAME_PROC_TOKENS):
                return True

        # Fallback: match Gersang title only when process name was unreadable
        if not p_low and t_low and any(tok in t_low for tok in _GAME_TITLE_TOKENS):
            return True
        return False

    def list_game_windows(self, target_process: str) -> list[GameWindowInfo]:
        if sys.platform != "win32" or self._user32 is None:
            return []

        from ctypes import wintypes

        u32 = self._user32
        primary_w = int(u32.GetSystemMetrics(_SM_CXSCREEN)) or 1920
        primary_h = int(u32.GetSystemMetrics(_SM_CYSCREEN)) or 1080
        results: list[GameWindowInfo] = []

        def _callback(hwnd: int, _lparam: int) -> bool:
            try:
                if not u32.IsWindowVisible(hwnd):
                    return True
                pid_dw = wintypes.DWORD(0)
                u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_dw))
                pid = int(pid_dw.value)
                if pid <= 0 or pid == self._own_pid:
                    return True

                proc_name, exe_path = self._get_process_identity(pid)
                title = ""
                tlen = u32.GetWindowTextLengthW(hwnd)
                if tlen > 0:
                    buf = ctypes.create_unicode_buffer(min(tlen + 1, 256))
                    if u32.GetWindowTextW(hwnd, buf, len(buf)) > 0:
                        title = buf.value

                if not self._matches_game(proc_name, title, target_process):
                    return True

                rect = wintypes.RECT()
                if not u32.GetWindowRect(hwnd, ctypes.byref(rect)):
                    return True
                w = int(rect.right - rect.left)
                h = int(rect.bottom - rect.top)
                if w < _MIN_GAME_WINDOW_W or h < _MIN_GAME_WINDOW_H:
                    return True

                is_min = bool(u32.IsIconic(hwnd))
                is_max = bool(u32.IsZoomed(hwnd))
                style = int(u32.GetWindowLongW(hwnd, _GWL_STYLE))
                has_caption = bool(style & _WS_CAPTION)
                is_fs = (not has_caption) and (w >= primary_w and h >= primary_h)

                results.append(
                    GameWindowInfo(
                        hwnd=int(hwnd),
                        pid=pid,
                        process_name=proc_name,
                        exe_path=exe_path,
                        title=title,
                        x=int(rect.left),
                        y=int(rect.top),
                        width=w,
                        height=h,
                        is_minimized=is_min,
                        is_maximized=is_max,
                        is_fullscreen=is_fs,
                    )
                )
            except Exception:
                pass
            return True

        cb = self._enum_proc_type(_callback)
        u32.EnumWindows(cb, 0)
        return results

    def move_window(self, hwnd: int, x: int, y: int) -> bool:
        if sys.platform != "win32" or self._user32 is None:
            return False
        try:
            ok = bool(
                self._user32.SetWindowPos(
                    hwnd,
                    0,
                    int(x),
                    int(y),
                    0,
                    0,
                    _SWP_NOSIZE | _SWP_NOZORDER | _SWP_NOACTIVATE,
                )
            )
            return ok
        except Exception as exc:
            logger.debug("SetWindowPos failed for hwnd=%s: %s", hwnd, exc)
            return False


@dataclass(slots=True)
class _TrackedWindow:
    key: str
    last_x: int
    last_y: int
    last_changed_at: float
    restore_target: tuple[int, int] | None = None
    restore_until: float = 0.0
    restore_attempts: int = 0


class GameWindowPositionManager:
    """Tracks Gersang windowed positions and restores them when the game launches."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        target_process: str = "Gersang.exe",
        saved_positions: dict[str, list[int]] | None = None,
        on_positions_changed: Callable[[dict[str, list[int]]], None] | None = None,
        backend: WindowPositionBackend | None = None,
        settle_sec: float = 1.0,
        startup_grace_sec: float = 4.0,
    ) -> None:
        self._enabled = bool(enabled)
        self._target_process = target_process or "Gersang.exe"
        self._saved: dict[str, list[int]] = {}
        if saved_positions:
            for k, v in saved_positions.items():
                if k and isinstance(v, (list, tuple)) and len(v) == 2:
                    self._saved[str(k)] = [int(v[0]), int(v[1])]
        self._on_changed = on_positions_changed
        self._backend: WindowPositionBackend = backend or _Win32WindowPositionBackend()
        self._settle_sec = max(0.0, float(settle_sec))
        self._startup_grace_sec = max(0.0, float(startup_grace_sec))
        self._tracked: dict[int, _TrackedWindow] = {}

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def saved_positions(self) -> dict[str, list[int]]:
        return {k: [v[0], v[1]] for k, v in self._saved.items()}

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = bool(enabled)

    def set_target_process(self, target_process: str) -> None:
        self._target_process = target_process or "Gersang.exe"

    def set_saved_positions(self, saved_positions: dict[str, list[int]] | None) -> None:
        self._saved.clear()
        if saved_positions:
            for k, v in saved_positions.items():
                if k and isinstance(v, (list, tuple)) and len(v) == 2:
                    self._saved[str(k)] = [int(v[0]), int(v[1])]

    @staticmethod
    def _assign_keys(windows: list[GameWindowInfo]) -> list[tuple[str, GameWindowInfo]]:
        """Assign deterministic storage keys per window (supports multi-client)."""
        ordered = sorted(windows, key=lambda w: w.hwnd)
        counts: dict[str, int] = {}
        assigned: list[tuple[str, GameWindowInfo]] = []
        for win in ordered:
            base = os.path.normcase(os.path.abspath(win.exe_path)) if win.exe_path else "default"
            idx = counts.get(base, 0) + 1
            counts[base] = idx
            key = base if idx == 1 else f"{base}#{idx}"
            assigned.append((key, win))
        return assigned

    @staticmethod
    def _is_windowed_candidate(win: GameWindowInfo) -> bool:
        if win.is_minimized or win.is_maximized or win.is_fullscreen:
            return False
        if win.width < _MIN_GAME_WINDOW_W or win.height < _MIN_GAME_WINDOW_H:
            return False
        # Windows moves minimized windows to -32000,-32000; guard even if IsIconic lagged
        if win.x <= -16000 or win.y <= -16000:
            return False
        return True

    def _clamp_to_virtual_screen(self, x: int, y: int, width: int, height: int) -> tuple[int, int]:
        vx1, vy1, vx2, vy2 = self._backend.get_virtual_screen_bounds()
        # Keep at least 120px horizontally and 60px vertically visible on desktop
        min_x = vx1 - max(0, width - 120)
        max_x = vx2 - 120
        min_y = vy1
        max_y = vy2 - 60
        cx = max(min_x, min(max_x, int(x)))
        cy = max(min_y, min(max_y, int(y)))
        return cx, cy

    def _lookup_saved(self, key: str) -> tuple[int, int] | None:
        val = self._saved.get(key)
        if val is None and key != "default" and "#" not in key:
            val = self._saved.get("default")
        if val is None or len(val) != 2:
            return None
        return int(val[0]), int(val[1])

    def _store_position(self, key: str, x: int, y: int) -> bool:
        changed = self._saved.get(key) != [x, y]
        self._saved[key] = [x, y]
        if key != "default" and "#" not in key and "default" not in self._saved:
            self._saved["default"] = [x, y]
            changed = True
        return changed

    def _emit_changed(self) -> None:
        if self._on_changed is not None:
            self._on_changed(self.saved_positions)

    def sync(self, *, now: float | None = None) -> list[tuple[str, int, int]]:
        """Poll Gersang windows: auto-restore new launches & remember moved positions.

        Returns list of `(key, x, y)` windows that were moved during this tick.
        """
        if not self._enabled:
            return []

        ts = time.monotonic() if now is None else float(now)
        windows = self._backend.list_game_windows(self._target_process)
        active_hwnds = {w.hwnd for w in windows}

        # Prune closed windows so the next launch is treated as a fresh window
        for gone in list(self._tracked.keys()):
            if gone not in active_hwnds:
                del self._tracked[gone]

        moved_events: list[tuple[str, int, int]] = []
        dirty = False

        for key, win in self._assign_keys(windows):
            if not self._is_windowed_candidate(win):
                continue

            tracked = self._tracked.get(win.hwnd)
            if tracked is None:
                # Newly detected Gersang window!
                saved = self._lookup_saved(key)
                if saved is not None:
                    tx, ty = self._clamp_to_virtual_screen(saved[0], saved[1], win.width, win.height)
                    moved = False
                    if abs(win.x - tx) > 2 or abs(win.y - ty) > 2:
                        moved = self._backend.move_window(win.hwnd, tx, ty)
                        if moved:
                            moved_events.append((key, tx, ty))
                    self._tracked[win.hwnd] = _TrackedWindow(
                        key=key,
                        last_x=tx if moved else win.x,
                        last_y=ty if moved else win.y,
                        last_changed_at=ts,
                        restore_target=(tx, ty),
                        restore_until=ts + self._startup_grace_sec,
                        restore_attempts=1 if moved else 0,
                    )
                else:
                    # First time seeing this client: wait for settle then save its position
                    self._tracked[win.hwnd] = _TrackedWindow(
                        key=key,
                        last_x=win.x,
                        last_y=win.y,
                        last_changed_at=ts,
                    )
                continue

            tracked.key = key

            # During initial startup grace window, re-apply if the game reset itself to (0,0)/center
            if tracked.restore_target is not None and ts <= tracked.restore_until:
                tx, ty = tracked.restore_target
                if abs(win.x - tx) > 2 or abs(win.y - ty) > 2:
                    if tracked.restore_attempts < 4:
                        if self._backend.move_window(win.hwnd, tx, ty):
                            tracked.restore_attempts += 1
                            tracked.last_x = tx
                            tracked.last_y = ty
                            tracked.last_changed_at = ts
                            moved_events.append((key, tx, ty))
                continue

            # Startup grace finished; clear restore lock so user drags are remembered
            tracked.restore_target = None

            if win.x != tracked.last_x or win.y != tracked.last_y:
                tracked.last_x = win.x
                tracked.last_y = win.y
                tracked.last_changed_at = ts
                continue

            # Position has been stationary for >= settle_sec -> persist if different from saved
            if (ts - tracked.last_changed_at) >= self._settle_sec:
                if self._saved.get(key) != [win.x, win.y]:
                    if self._store_position(key, win.x, win.y):
                        dirty = True

        if dirty:
            self._emit_changed()

        return moved_events

    def save_current_positions(self) -> list[tuple[str, int, int]]:
        """Immediately capture and save all currently open windowed Gersang windows."""
        windows = self._backend.list_game_windows(self._target_process)
        saved_now: list[tuple[str, int, int]] = []
        now = time.monotonic()
        dirty = False
        for key, win in self._assign_keys(windows):
            if not self._is_windowed_candidate(win):
                continue
            if self._store_position(key, win.x, win.y):
                dirty = True
            self._tracked[win.hwnd] = _TrackedWindow(
                key=key,
                last_x=win.x,
                last_y=win.y,
                last_changed_at=now,
            )
            saved_now.append((key, win.x, win.y))
        if dirty or saved_now:
            self._emit_changed()
        return saved_now

    def restore_now(self) -> list[tuple[str, int, int]]:
        """Immediately move all currently open windowed Gersang windows to saved positions."""
        windows = self._backend.list_game_windows(self._target_process)
        restored: list[tuple[str, int, int]] = []
        now = time.monotonic()
        for key, win in self._assign_keys(windows):
            if not self._is_windowed_candidate(win):
                continue
            saved = self._lookup_saved(key)
            if saved is None:
                continue
            tx, ty = self._clamp_to_virtual_screen(saved[0], saved[1], win.width, win.height)
            if self._backend.move_window(win.hwnd, tx, ty):
                self._tracked[win.hwnd] = _TrackedWindow(
                    key=key,
                    last_x=tx,
                    last_y=ty,
                    last_changed_at=now,
                )
                restored.append((key, tx, ty))
        return restored

    def summary_text(self) -> str:
        """Compact Korean summary of remembered window positions for UI display."""
        entries = [(k, v) for k, v in self._saved.items() if k != "default"]
        if not entries:
            if "default" in self._saved:
                x, y = self._saved["default"]
                return f"저장된 창 위치: ({x}, {y})"
            return "저장된 창 위치 없음 (창 이동 후 1초 뒤 자동 기억)"
        if len(entries) == 1:
            x, y = entries[0][1]
            return f"저장된 창 위치: ({x}, {y})"
        coords = ", ".join(f"#{i + 1}({v[0]},{v[1]})" for i, (_, v) in enumerate(entries[:3]))
        return f"저장된 창 위치 {len(entries)}개: {coords}"
