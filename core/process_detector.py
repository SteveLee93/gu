"""Process network endpoint auto-detection using psutil (F1).

Strictly read-only: queries OS socket tables via psutil to discover which remote
IP/port a running process (e.g., Gersang.exe) communicates with.
"""

from __future__ import annotations

import logging
import socket
from dataclasses import dataclass
from typing import Literal

logger = logging.getLogger(__name__)

ConnProtocol = Literal["TCP", "UDP"]


@dataclass(frozen=True, slots=True)
class ProcessConnection:
    """Active network connection belonging to a running OS process."""

    pid: int
    process_name: str
    protocol: ConnProtocol
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str = ""

    def display_label(self) -> str:
        status_part = f" [{self.status}]" if self.status else ""
        return (
            f"{self.process_name} (PID {self.pid}) | {self.protocol} "
            f"{self.remote_ip}:{self.remote_port}{status_part}"
        )


def _is_loopback_or_empty(ip: str) -> bool:
    return not ip or ip in ("0.0.0.0", "::", "127.0.0.1", "::1")


def list_network_processes(
    *,
    include_loopback: bool = False,
) -> list[ProcessConnection]:
    """Return active remote TCP/UDP connections mapped to their owning process names."""
    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError(
            "psutil 패키지가 설치되어 있지 않습니다. `pip install psutil`을 실행해 주세요."
        ) from exc

    pid_name_cache: dict[int, str] = {}
    results: list[ProcessConnection] = []
    seen: set[tuple[int, str, str, int]] = set()
    raw_entries: list[tuple[int | None, object]] = []

    try:
        for conn in psutil.net_connections(kind="inet"):
            raw_entries.append((conn.pid, conn))
    except (psutil.AccessDenied, RuntimeError, OSError) as exc:
        logger.warning(
            "전체 프로세스 소켓 조회에 실패하여 프로세스별 조회로 전환합니다: %s",
            exc,
        )
        for proc in psutil.process_iter(attrs=["pid", "name"]):
            try:
                p_name = str(proc.info.get("name") or f"PID-{proc.pid}")
                pid_name_cache[proc.pid] = p_name
                for conn in proc.net_connections(kind="inet"):
                    raw_entries.append((proc.pid, conn))
            except (
                psutil.AccessDenied,
                psutil.NoSuchProcess,
                psutil.ZombieProcess,
                RuntimeError,
                OSError,
            ):
                continue

    for pid, conn in raw_entries:
        if not conn.raddr:  # type: ignore[attr-defined]
            continue
        remote_ip = str(conn.raddr.ip)  # type: ignore[attr-defined]
        remote_port = int(conn.raddr.port)  # type: ignore[attr-defined]
        if not include_loopback and _is_loopback_or_empty(remote_ip):
            continue

        if pid is None or pid <= 0:
            continue

        proc_name = pid_name_cache.get(pid)
        if proc_name is None:
            try:
                proc_name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                proc_name = f"PID-{pid}"
            pid_name_cache[pid] = proc_name

        proto: ConnProtocol = "UDP" if conn.type == socket.SOCK_DGRAM else "TCP"  # type: ignore[attr-defined]
        dedup_key = (pid, proto, remote_ip, remote_port)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        local_ip = str(conn.laddr.ip) if conn.laddr else ""  # type: ignore[attr-defined]
        local_port = int(conn.laddr.port) if conn.laddr else 0  # type: ignore[attr-defined]
        status = str(getattr(conn, "status", "") or "")

        results.append(
            ProcessConnection(
                pid=pid,
                process_name=proc_name,
                protocol=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status=status,
            )
        )

    results.sort(
        key=lambda c: (
            0 if c.status == "ESTABLISHED" else 1,
            c.process_name.lower(),
            c.remote_ip,
            c.remote_port,
        )
    )
    return results


def find_connections_by_process(
    process_query: str,
    *,
    include_loopback: bool = False,
) -> list[ProcessConnection]:
    """Filter active network connections whose process name contains `process_query`."""
    query = process_query.strip().lower()
    if not query:
        return []
    return [
        conn
        for conn in list_network_processes(include_loopback=include_loopback)
        if query in conn.process_name.lower()
    ]


def suggest_target_endpoint(
    process_query: str,
) -> ProcessConnection | None:
    """Return the most likely primary game server connection for a process name."""
    matches = find_connections_by_process(process_query)
    if not matches:
        return None
    # Prefer ESTABLISHED TCP connections first
    for conn in matches:
        if conn.protocol == "TCP" and conn.status == "ESTABLISHED":
            return conn
    return matches[0]
