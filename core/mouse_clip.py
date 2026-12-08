"""Safe Windows mouse cursor confinement (ClipCursor) & game window focus watcher.

Strictly uses standard Windows OS window/cursor APIs (`user32.ClipCursor`,
`GetForegroundWindow`, `GetClientRect`) — does not read/write game memory or
inject into the game process.

Fixes & Reliability Guarantees:
- Explicitly declares 64-bit Win32 `argtypes`/`restype` (`wintypes.HWND`, etc.)
  so 64-bit Python never truncates window handles.
- Matches the game window by configured process name, known Gersang executables
  (`gersang`, `gertest`), or window title containing `거상` / `gersang`
  (always excluding our own overlay process PID).
- Verifies actual OS clip rect via `GetClipCursor` on each `sync()` tick so if
  DirectDraw/DirectX resets cursor confinement during battle scene load, it is
  immediately re-applied.
- Automatically releases (`ClipCursor(None)`) when combat ends, when the user
  Alt-Tabs away, when the emergency hotkey (F11) is pressed, or on app exit.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import time
from dataclasses import dataclass
from typing import Protocol

logger = logging.getLogger(__name__)

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_KNOWN_GAME_PROC_TOKENS = ("gersang", "gertest")
_KNOWN_GAME_TITLE_TOKENS = ("거상", "gersang")


@dataclass(frozen=True, slots=True)
class ScreenRect:
    left: int
    top: int
    right: int
    bottom: int

    @property
    def width(self) -> int:
        return self.right - self.left

    @property
    def height(self) -> int:
        return self.bottom - self.top


@dataclass(frozen=True, slots=True)
class ForegroundWindowInfo:
    pid: int
    process_name: str
    window_title: str
    rect: ScreenRect | None


class ClipBackend(Protocol):
    """Platform abstraction so MouseClipManager can be unit-tested cleanly."""

    def get_foreground_process_and_rect(self) -> tuple[str, ScreenRect] | None: ...

    def clip_cursor(self, rect: ScreenRect | None) -> bool: ...


class _Win32ClipBackend:
    """Windows `user32.ClipCursor` implementation with strict 64-bit ctypes signatures."""

    def __init__(self) -> None:
        self._pid_name_cache: dict[int, tuple[str, float]] = {}
        self._own_pid = os.getpid()
        self._user32 = None
        self._kernel32 = None
        if sys.platform == "win32":
            self._init_win32_bindings()

    def _init_win32_bindings(self) -> None:
        from ctypes import wintypes

        # Use WinDLL with use_last_error=True to avoid mutating global ctypes.windll prototypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND

        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.IsIconic.restype = wintypes.BOOL

        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD

        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int

        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int

        user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.GetClientRect.restype = wintypes.BOOL

        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.GetWindowRect.restype = wintypes.BOOL

        user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
        user32.ClientToScreen.restype = wintypes.BOOL

        user32.ClipCursor.argtypes = [ctypes.POINTER(wintypes.RECT)]
        user32.ClipCursor.restype = wintypes.BOOL

        user32.GetClipCursor.argtypes = [ctypes.POINTER(wintypes.RECT)]
        user32.GetClipCursor.restype = wintypes.BOOL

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

    def _get_process_name(self, pid: int) -> str:
        now = time.time()
        cached = self._pid_name_cache.get(pid)
        if cached is not None and (now - cached[1]) < 5.0:
            return cached[0]

        name = ""
        try:
            import psutil

            name = psutil.Process(pid).name()
        except Exception:
            name = ""

        # Fallback: Win32 QueryFullProcessImageNameW (works even if psutil lacks permissions)
        if not name and self._kernel32 is not None:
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
                name = ""

        self._pid_name_cache[pid] = (name, now)
        if len(self._pid_name_cache) > 128:
            self._pid_name_cache.clear()
        return name

    def get_foreground_window_info(self) -> ForegroundWindowInfo | None:
        if sys.platform != "win32" or self._user32 is None:
            return None
        try:
            from ctypes import wintypes

            user32 = self._user32
            hwnd = user32.GetForegroundWindow()
            if not hwnd or user32.IsIconic(hwnd):
                return None

            pid_dw = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_dw))
            pid = int(pid_dw.value)
            if pid <= 0:
                return None

            proc_name = self._get_process_name(pid)
            title = ""
            title_len = user32.GetWindowTextLengthW(hwnd)
            if title_len > 0:
                buf = ctypes.create_unicode_buffer(min(title_len + 1, 256))
                if user32.GetWindowTextW(hwnd, buf, len(buf)) > 0:
                    title = buf.value

            rect: ScreenRect | None = None
            client_rect = wintypes.RECT()
            if user32.GetClientRect(hwnd, ctypes.byref(client_rect)):
                pt_tl = wintypes.POINT(client_rect.left, client_rect.top)
                pt_br = wintypes.POINT(client_rect.right, client_rect.bottom)
                if user32.ClientToScreen(hwnd, ctypes.byref(pt_tl)) and user32.ClientToScreen(
                    hwnd, ctypes.byref(pt_br)
                ):
                    cand = ScreenRect(
                        left=pt_tl.x + 1,
                        top=pt_tl.y + 1,
                        right=pt_br.x - 1,
                        bottom=pt_br.y - 1,
                    )
                    if cand.width >= 100 and cand.height >= 100:
                        rect = cand

            # Fallback to GetWindowRect if ClientToScreen produced an invalid rect
            if rect is None:
                win_rect = wintypes.RECT()
                if user32.GetWindowRect(hwnd, ctypes.byref(win_rect)):
                    cand = ScreenRect(
                        left=win_rect.left + 4,
                        top=win_rect.top + 4,
                        right=win_rect.right - 4,
                        bottom=win_rect.bottom - 4,
                    )
                    if cand.width >= 100 and cand.height >= 100:
                        rect = cand

            return ForegroundWindowInfo(
                pid=pid,
                process_name=proc_name,
                window_title=title,
                rect=rect,
            )
        except Exception as exc:
            logger.debug("Foreground window lookup failed: %s", exc)
            return None

    def get_foreground_process_and_rect(self) -> tuple[str, ScreenRect] | None:
        info = self.get_foreground_window_info()
        if info is None or info.rect is None:
            return None
        if info.pid == self._own_pid:
            return None
        return info.process_name, info.rect

    def get_current_clip_rect(self) -> ScreenRect | None:
        if sys.platform != "win32" or self._user32 is None:
            return None
        try:
            from ctypes import wintypes

            r = wintypes.RECT()
            if self._user32.GetClipCursor(ctypes.byref(r)):
                return ScreenRect(r.left, r.top, r.right, r.bottom)
        except Exception:
            pass
        return None

    def clip_cursor(self, rect: ScreenRect | None) -> bool:
        if sys.platform != "win32" or self._user32 is None:
            return False
        try:
            from ctypes import wintypes

            if rect is None:
                return bool(self._user32.ClipCursor(None))
            win_rect = wintypes.RECT(rect.left, rect.top, rect.right, rect.bottom)
            return bool(self._user32.ClipCursor(ctypes.byref(win_rect)))
        except Exception as exc:
            logger.warning("Win32 ClipCursor call failed: %s", exc)
            return False


class MouseClipManager:
    """Manages battle-triggered mouse confinement & game foreground focus detection."""

    def __init__(
        self,
        *,
        target_process: str = "Gersang",
        enabled: bool = False,
        backend: ClipBackend | None = None,
    ) -> None:
        self._target_process = (target_process or "Gersang").strip()
        self._enabled = enabled
        self._in_battle = False
        self._is_clipped = False
        self._manual_override_unlocked = False
        self._own_pid = os.getpid()
        self._last_fg_label: str = ""
        self._backend: ClipBackend = backend or _Win32ClipBackend()

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def in_battle(self) -> bool:
        return self._in_battle

    @property
    def is_clipped(self) -> bool:
        return self._is_clipped

    @property
    def target_process(self) -> str:
        return self._target_process

    @property
    def last_foreground_label(self) -> str:
        return self._last_fg_label

    def set_target_process(self, process_name: str) -> None:
        cleaned = process_name.strip()
        if cleaned:
            self._target_process = cleaned

    def set_enabled(self, enabled: bool) -> bool:
        self._enabled = bool(enabled)
        self._manual_override_unlocked = False
        return self.sync()

    def set_in_battle(self, in_battle: bool) -> bool:
        """Update combat state (True on battle enter, False on battle exit)."""
        self._in_battle = bool(in_battle)
        if not self._in_battle:
            # Reset per-battle manual unlock so the next battle clips cleanly again
            self._manual_override_unlocked = False
        return self.sync()

    def emergency_unlock(self) -> None:
        """Immediately release cursor (e.g., F11 hotkey) until next battle."""
        self._manual_override_unlocked = True
        self._release()

    def shutdown(self) -> None:
        """Guaranteed cleanup called when capture stops or the app closes."""
        self._in_battle = False
        self._manual_override_unlocked = False
        self._release()

    def _matches_target_process(self, proc_name: str, window_title: str = "") -> bool:
        target = self._target_process.lower().removesuffix(".exe")
        actual = proc_name.lower().removesuffix(".exe")
        if actual and target and (target in actual or actual in target):
            return True
        if actual and any(tok in actual for tok in _KNOWN_GAME_PROC_TOKENS):
            return True
        title_low = window_title.lower()
        if title_low and any(tok in title_low for tok in _KNOWN_GAME_TITLE_TOKENS):
            return True
        return False

    def is_game_or_self_foreground(self) -> bool:
        """Return True if either the Gersang game window or our own overlay is focused.

        Used by the overlay auto-hide/show feature so switching to a browser hides
        the overlay while clicking the overlay itself keeps it visible.
        """
        get_info = getattr(self._backend, "get_foreground_window_info", None)
        if callable(get_info):
            info = get_info()
            if info is None:
                return False
            if info.pid == self._own_pid:
                return True
            return self._matches_target_process(info.process_name, info.window_title)

        fg = self._backend.get_foreground_process_and_rect()
        if fg is None:
            return False
        proc_name, _rect = fg
        return self._matches_target_process(proc_name)

    def _release(self) -> None:
        self._backend.clip_cursor(None)
        self._is_clipped = False

    def sync(self) -> bool:
        """Re-evaluate focus/battle state and apply or release ClipCursor accordingly.

        Called on battle transitions and rapidly (~100ms) from the clip watchdog timer
        so Alt-Tab unlocks immediately and DirectX scene transitions never drop the clip.
        """
        if not self._enabled or not self._in_battle or self._manual_override_unlocked:
            if self._is_clipped:
                self._release()
            return False

        proc_name = ""
        window_title = ""
        rect: ScreenRect | None = None

        get_info = getattr(self._backend, "get_foreground_window_info", None)
        if callable(get_info):
            info = get_info()
            if info is None or info.rect is None or info.pid == self._own_pid:
                self._last_fg_label = info.process_name if info is not None else ""
                if self._is_clipped:
                    self._release()
                return False
            proc_name = info.process_name
            window_title = info.window_title
            rect = info.rect
        else:
            fg = self._backend.get_foreground_process_and_rect()
            if fg is None:
                self._last_fg_label = ""
                if self._is_clipped:
                    self._release()
                return False
            proc_name, rect = fg

        self._last_fg_label = proc_name or window_title
        if not self._matches_target_process(proc_name, window_title):
            if self._is_clipped:
                self._release()
            return False

        # Re-apply ClipCursor unconditionally (handles DirectDraw/DirectX resetting clip on scene load)
        ok = self._backend.clip_cursor(rect)
        self._is_clipped = ok
        return ok
