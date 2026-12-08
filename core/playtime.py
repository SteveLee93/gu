"""Character & game client online elapsed-time tracker (캐릭터 접속 시간 측정).

Combines two strictly read-only sources:
1. Running `Gersang.exe` OS process creation time (`psutil.Process.create_time()`),
   so even if this overlay is opened *after* the user has already been playing
   for 1+ hours, the elapsed connection duration is immediately accurate.
2. Live in-game character login registration (`CHAT_OP_REGISTER` on port 4011),
   which refines the start timestamp whenever the user logs into or switches
   characters within an already-open client.
"""

from __future__ import annotations

from dataclasses import dataclass
import datetime
import time
from typing import Callable

_EXCLUDED_PROCS = {"run.exe", "gersangstation.exe", "python.exe", "pythonw.exe"}
_GAME_PROC_TOKENS = ("gersang", "gertest")


@dataclass(frozen=True, slots=True)
class RunningGameProcess:
    pid: int
    name: str
    started_at: float
    exe_path: str = ""


@dataclass(frozen=True, slots=True)
class OnlineTimeSnapshot:
    is_connected: bool
    elapsed_sec: float
    started_at: float | None
    character_name: str
    source_label: str
    active_processes: tuple[RunningGameProcess, ...]
    formatted_short: str
    formatted_hms: str
    tooltip_text: str


def format_korean_duration(elapsed_sec: float) -> str:
    """Format elapsed seconds into concise Korean duration (e.g., '1시간 23분', '14분', '42초')."""
    total = max(0, int(elapsed_sec))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}시간 {minutes:02d}분"
    if minutes > 0:
        return f"{minutes}분"
    return f"{secs}초"


def format_hms_duration(elapsed_sec: float) -> str:
    total = max(0, int(elapsed_sec))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def list_running_game_processes(target_process: str = "Gersang.exe") -> list[RunningGameProcess]:
    """Return all currently running Gersang game processes sorted by start time (oldest first)."""
    try:
        import psutil
    except ImportError:
        return []

    target_low = (target_process or "Gersang.exe").strip().lower()
    target_stem = target_low.removesuffix(".exe")
    found: list[RunningGameProcess] = []

    for proc in psutil.process_iter(["pid", "name", "create_time", "exe"]):
        try:
            name = str(proc.info.get("name") or "").strip()
            low = name.lower()
            if not low or low in _EXCLUDED_PROCS:
                continue
            if not (
                low == target_low
                or (target_stem and target_stem in low)
                or any(tok in low for tok in _GAME_PROC_TOKENS)
            ):
                continue
            ctime = float(proc.info.get("create_time") or 0.0)
            if ctime <= 0:
                continue
            exe = str(proc.info.get("exe") or "")
            found.append(
                RunningGameProcess(
                    pid=int(proc.info["pid"]),
                    name=name,
                    started_at=ctime,
                    exe_path=exe,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

    found.sort(key=lambda p: (p.started_at, p.pid))
    return found


class OnlineTimeTracker:
    """Tracks how long the user's Gersang character/client has been connected."""

    def __init__(
        self,
        *,
        target_process: str = "Gersang.exe",
        process_lister: Callable[[str], list[RunningGameProcess]] = list_running_game_processes,
        poll_interval_sec: float = 2.0,
    ) -> None:
        self._target_process = target_process or "Gersang.exe"
        self._process_lister = process_lister
        self._poll_interval_sec = max(0.2, float(poll_interval_sec))

        self._last_poll_wall: float = 0.0
        self._processes: list[RunningGameProcess] = []
        self._tracked_pid: int | None = None
        self._process_started_at: float | None = None

        self._character_name: str = ""
        self._char_login_at: float | None = None
        self._manual_reset_at: float | None = None

    def set_target_process(self, target_process: str) -> None:
        self._target_process = target_process or "Gersang.exe"
        self._last_poll_wall = 0.0

    def on_character_login(self, character_name: str, timestamp: float | None = None) -> None:
        """Record an exact in-game character login/switch packet timestamp."""
        ts = time.time() if timestamp is None else float(timestamp)
        cleaned = character_name.strip()
        if cleaned:
            self._character_name = cleaned
        self._char_login_at = ts
        self._manual_reset_at = None

    def reset_to_now(self, now: float | None = None) -> None:
        """Manually restart the displayed online duration from 0 at `now`."""
        self._manual_reset_at = time.time() if now is None else float(now)

    def reset_to_process_start(self) -> None:
        """Clear manual/character overrides and fall back to Gersang.exe launch time."""
        self._manual_reset_at = None
        self._char_login_at = None

    def poll_processes(self, *, now: float | None = None, force: bool = False) -> None:
        wall = time.time() if now is None else float(now)
        if not force and (wall - self._last_poll_wall) < self._poll_interval_sec:
            return
        self._last_poll_wall = wall

        procs = self._process_lister(self._target_process)
        self._processes = procs

        if not procs:
            # Game closed -> reset state cleanly so next launch starts fresh
            self._tracked_pid = None
            self._process_started_at = None
            self._char_login_at = None
            self._manual_reset_at = None
            return

        active_pids = {p.pid for p in procs}
        if self._tracked_pid not in active_pids:
            primary = procs[0]
            self._tracked_pid = primary.pid
            self._process_started_at = primary.started_at
            # Discard stale login/manual timestamps from a previous closed process
            if self._char_login_at is not None and self._char_login_at < primary.started_at - 5.0:
                self._char_login_at = None
            if self._manual_reset_at is not None and self._manual_reset_at < primary.started_at - 5.0:
                self._manual_reset_at = None
        else:
            for p in procs:
                if p.pid == self._tracked_pid:
                    self._process_started_at = p.started_at
                    break

    def snapshot(self, *, now: float | None = None, force_poll: bool = False) -> OnlineTimeSnapshot:
        wall = time.time() if now is None else float(now)
        self.poll_processes(now=wall, force=force_poll)

        started_at: float | None = None
        source_label = "미접속"

        if self._manual_reset_at is not None and (self._processes or self._char_login_at is not None):
            started_at = self._manual_reset_at
            source_label = "수동 기준"
        elif self._char_login_at is not None:
            started_at = self._char_login_at
            source_label = (
                f"캐릭터 접속 ({self._character_name})"
                if self._character_name
                else "캐릭터 접속"
            )
        elif self._process_started_at is not None:
            started_at = self._process_started_at
            source_label = "Gersang.exe 실행 시각"

        if started_at is None:
            return OnlineTimeSnapshot(
                is_connected=False,
                elapsed_sec=0.0,
                started_at=None,
                character_name=self._character_name,
                source_label="미접속",
                active_processes=(),
                formatted_short="미접속",
                formatted_hms="00:00:00",
                tooltip_text="실행 중인 거상 클라이언트가 없습니다.\n게임 접속 시 자동으로 접속 시간을 측정합니다.",
            )

        elapsed = max(0.0, wall - started_at)
        short_str = format_korean_duration(elapsed)
        hms_str = format_hms_duration(elapsed)
        start_clock = datetime.datetime.fromtimestamp(started_at).strftime("%H:%M:%S")

        tip_lines = [
            f"접속 경과: {short_str} ({hms_str})",
            f"접속 시각: {start_clock}  [{source_label}]",
        ]
        if len(self._processes) > 1:
            tip_lines.append("")
            tip_lines.append(f"실행 중인 클라이언트 ({len(self._processes)}개):")
            for idx, proc in enumerate(self._processes, start=1):
                p_elap = format_korean_duration(max(0.0, wall - proc.started_at))
                p_clk = datetime.datetime.fromtimestamp(proc.started_at).strftime("%H:%M")
                tip_lines.append(f"  {idx}클라 (PID {proc.pid}): {p_elap} ({p_clk} 시작)")
        tip_lines.append("")
        tip_lines.append("클릭: 접속 시간 수동 재시작 / 기준 복원")

        return OnlineTimeSnapshot(
            is_connected=True,
            elapsed_sec=elapsed,
            started_at=started_at,
            character_name=self._character_name,
            source_label=source_label,
            active_processes=tuple(self._processes),
            formatted_short=short_str,
            formatted_hms=hms_str,
            tooltip_text="\n".join(tip_lines),
        )
