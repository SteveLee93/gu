"""Local RFC-6455 WebSocket game-start bridge (127.0.0.1:1818) and `Run.exe` launcher.

When the user triggers game launch on the official Gersang homepage
(`socketStart('<server>')`), the browser connects to `ws://127.0.0.1:1818` and
sends a tab-delimited one-time launch token (`<prefix>\\t<id>\\t<token>[\\t<account_id>]`).
This module receives that token locally, replies `"OK"`, closes the socket, and
starts `{client_dir}\\Run.exe` with the received arguments.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import logging
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_LAUNCH_HOST = "127.0.0.1"
DEFAULT_LAUNCH_PORT = 1818
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class LaunchError(RuntimeError):
    """Raised when launching Gersang fails."""


class PortInUseError(LaunchError):
    """Raised when 127.0.0.1:1818 is already occupied by another launcher."""


class LaunchTimeoutError(LaunchError):
    """Raised when the browser does not deliver a launch token in time."""


class LaunchCancelledError(LaunchError):
    """Raised when the user cancels a pending game launch."""


@dataclass(frozen=True, slots=True)
class GameStartPayload:
    user_id: str
    pw_token: str
    account_id: str | None = None

    def to_command_args(self) -> str:
        if self.account_id:
            return f"{self.user_id}\t{self.pw_token}\t{self.account_id}"
        return f"{self.user_id}\t{self.pw_token}"

    def __repr__(self) -> str:
        # Never expose one-time pw_token in logs or tracebacks
        return (
            f"GameStartPayload(user_id={self.user_id!r}, pw_token='***', "
            f"account_id={self.account_id!r})"
        )


def parse_game_start_payload(raw_text: str) -> GameStartPayload | None:
    """Parse tab-separated Gersang launch payload from local WebSocket."""
    if not raw_text:
        return None
    cleaned = raw_text.strip("\r\n\x00")
    parts = cleaned.split("\t")
    if len(parts) < 3:
        return None
    user_id = parts[1].strip()
    pw_token = parts[2].strip()
    if not user_id or not pw_token:
        return None
    account_id = parts[3].strip() if len(parts) >= 4 and parts[3].strip() else None
    return GameStartPayload(user_id=user_id, pw_token=pw_token, account_id=account_id)


def _compute_ws_accept(sec_websocket_key: str) -> str:
    digest = hashlib.sha1((sec_websocket_key.strip() + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _recv_exact(
    conn: Any,
    n: int,
    deadline: float,
    cancel_event: threading.Event,
    leftover: bytearray | None = None,
) -> bytes:
    buf = bytearray()
    if leftover:
        take = min(n, len(leftover))
        buf.extend(leftover[:take])
        del leftover[:take]
    while len(buf) < n:
        if cancel_event.is_set():
            raise LaunchCancelledError("게임 실행이 취소되었습니다.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LaunchTimeoutError("게임 실행 토큰 수신 시간이 초과되었습니다.")
        conn.settimeout(min(0.25, remaining))
        try:
            chunk = conn.recv(n - len(buf))
        except socket.timeout:
            continue
        if not chunk:
            raise LaunchError("브라우저 연결이 예기치 않게 종료되었습니다.")
        buf.extend(chunk)
    return bytes(buf)


def _recv_http_headers(
    conn: Any, deadline: float, cancel_event: threading.Event
) -> tuple[str, bytearray]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) > 16384:
            raise LaunchError("WebSocket 핸드셰이크 헤더가 너무 큽니다.")
        if cancel_event.is_set():
            raise LaunchCancelledError("게임 실행이 취소되었습니다.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LaunchTimeoutError("WebSocket 핸드셰이크 시간이 초과되었습니다.")
        conn.settimeout(min(0.25, remaining))
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            continue
        if not chunk:
            raise LaunchError("WebSocket 핸드셰이크 도중 연결이 닫혔습니다.")
        buf.extend(chunk)
    sep_idx = buf.index(b"\r\n\r\n") + 4
    header_bytes = bytes(buf[:sep_idx])
    leftover = bytearray(buf[sep_idx:])
    return header_bytes.decode("utf-8", errors="replace"), leftover


def _encode_ws_frame(opcode: int, payload: bytes) -> bytes:
    """Encode an unmasked server-to-client RFC-6455 frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


def _read_ws_text_message(
    conn: Any,
    deadline: float,
    cancel_event: threading.Event,
    leftover: bytearray | None = None,
) -> str:
    """Read one complete RFC-6455 text message (handles masking, fragmentation, ping)."""
    fragments = bytearray()
    while True:
        hdr = _recv_exact(conn, 2, deadline, cancel_event, leftover)
        b1, b2 = hdr[0], hdr[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F

        if length == 126:
            length = struct.unpack("!H", _recv_exact(conn, 2, deadline, cancel_event, leftover))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(conn, 8, deadline, cancel_event, leftover))[0]

        if length > 65536:
            raise LaunchError(f"비정상적으로 큰 WebSocket 페이로드 ({length} bytes).")

        mask_key = _recv_exact(conn, 4, deadline, cancel_event, leftover) if masked else b""
        payload = _recv_exact(conn, length, deadline, cancel_event, leftover) if length > 0 else b""

        if masked and payload:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

        if opcode == 0x8:  # Close
            raise LaunchError("브라우저가 토큰 전송 전 WebSocket 연결을 종료했습니다.")
        if opcode == 0x9:  # Ping -> Pong
            conn.sendall(_encode_ws_frame(0xA, payload))
            continue
        if opcode == 0xA:  # Pong
            continue
        if opcode in (0x1, 0x2, 0x0):  # Text / Binary / Continuation
            fragments.extend(payload)
            if fin:
                return bytes(fragments).decode("utf-8", errors="replace")


class LocalLaunchSocketServer:
    """Single-shot RFC-6455 WebSocket listener on `127.0.0.1:1818`."""

    def __init__(
        self,
        host: str = DEFAULT_LAUNCH_HOST,
        port: int = DEFAULT_LAUNCH_PORT,
    ) -> None:
        self._host = host
        self._port = port
        self._cancel = threading.Event()
        self._sock: socket.socket | None = None
        self._bound_port: int = port

    @property
    def port(self) -> int:
        return self._bound_port

    def bind(self) -> int:
        """Bind and start listening immediately so callers know the port is ready."""
        if self._sock is not None:
            return self._bound_port

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Do not set SO_REUSEADDR on Windows so port conflicts with official launcher are caught
        if sys.platform != "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self._host, self._port))
            sock.listen(4)
            sock.settimeout(0.25)
        except OSError as exc:
            sock.close()
            if exc.errno in (10048, 98, 48):  # WSAEADDRINUSE / EADDRINUSE
                raise PortInUseError(
                    f"로컬 실행 포트({self._host}:{self._port})가 이미 사용 중입니다. "
                    "거상 공식 런처나 거상 스테이션이 실행 중이라면 종료 후 다시 시도해 주세요."
                ) from exc
            raise LaunchError(f"로컬 실행 소켓 시작 실패: {exc}") from exc

        self._sock = sock
        self._bound_port = int(sock.getsockname()[1])
        return self._bound_port

    def cancel(self) -> None:
        self._cancel.set()
        self.close()

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _handle_client_socket(
        self, conn: Any, deadline: float
    ) -> GameStartPayload | None:
        """Process one accepted TCP connection; return payload or None if non-WS probe."""
        raw_http, leftover = _recv_http_headers(conn, deadline, self._cancel)
        sec_key = ""
        for line in raw_http.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "sec-websocket-key":
                    sec_key = v.strip()
                    break
        if not sec_key:
            return None

        accept_val = _compute_ws_accept(sec_key)
        handshake = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_val}\r\n"
            "\r\n"
        )
        conn.sendall(handshake.encode("ascii"))

        msg = _read_ws_text_message(conn, deadline, self._cancel, leftover)
        payload = parse_game_start_payload(msg)
        if payload is None:
            raise LaunchError("홈페이지에서 전달된 실행 토큰 형식이 올바르지 않습니다.")

        try:
            conn.sendall(_encode_ws_frame(0x1, b"OK"))
            conn.sendall(_encode_ws_frame(0x8, b""))
        except OSError:
            pass
        return payload

    def wait_for_payload(self, timeout_sec: float = 15.0) -> GameStartPayload:
        """Accept one browser WebSocket connection, parse the launch token, reply 'OK'."""
        if self._sock is None:
            self.bind()

        assert self._sock is not None
        deadline = time.monotonic() + max(1.0, float(timeout_sec))

        try:
            while True:
                if self._cancel.is_set():
                    raise LaunchCancelledError("게임 실행이 취소되었습니다.")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LaunchTimeoutError(
                        "홈페이지에서 게임 실행 신호를 받지 못했습니다. "
                        "로그인 상태와 서버 선택을 확인한 뒤 다시 시도해 주세요."
                    )

                try:
                    conn, _addr = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    if self._cancel.is_set():
                        raise LaunchCancelledError("게임 실행이 취소되었습니다.") from exc
                    raise LaunchError(f"로컬 실행 소켓 수신 오류: {exc}") from exc

                with conn:
                    payload = self._handle_client_socket(conn, deadline)
                    if payload is not None:
                        return payload
        finally:
            self.close()


def list_running_gersang_dirs() -> set[str]:
    """Return normalized lowercase paths of directories with running `Gersang.exe`/`Run.exe`."""
    try:
        import psutil
    except ImportError:
        return set()

    dirs: set[str] = set()
    for proc in psutil.process_iter(["name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in ("gersang.exe", "run.exe"):
                continue
            exe = proc.info.get("exe") or ""
            if exe:
                dirs.add(os.path.normcase(str(Path(exe).parent.resolve())))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return dirs


def is_client_dir_running(client_dir: str | Path) -> bool:
    if not str(client_dir or "").strip():
        return False
    norm = os.path.normcase(str(Path(client_dir).resolve()))
    return norm in list_running_gersang_dirs()


def launch_run_exe(
    client_dir: str | Path,
    payload: GameStartPayload,
    *,
    elevate: bool = True,
) -> None:
    """Start `{client_dir}\\Run.exe` with the received one-time launch arguments."""
    root = Path(client_dir).resolve()
    run_exe = root / "Run.exe"
    if not run_exe.is_file():
        raise LaunchError(f"Run.exe를 찾을 수 없습니다: {run_exe}")

    args = payload.to_command_args()

    if sys.platform != "win32":
        raise LaunchError("거상 클라이언트 실행은 Windows 환경에서만 지원됩니다.")

    verb = "runas" if elevate else "open"
    ret = ctypes.windll.shell32.ShellExecuteW(
        None,
        verb,
        str(run_exe),
        args,
        str(root),
        1,  # SW_SHOWNORMAL
    )
    if ret <= 32:
        if ret == 5:
            raise LaunchError("관리자 권한 승인(UAC)이 거부되어 실행하지 못했습니다.")
        if ret == 2:
            raise LaunchError(f"실행 파일을 찾을 수 없습니다: {run_exe}")
        raise LaunchError(f"Run.exe 실행 실패 (ShellExecuteW 반환 코드={ret})")
