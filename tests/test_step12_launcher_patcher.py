"""Step 12 tests: DPAPI account vault, official CDN patcher, 1818 WebSocket bridge, and LauncherTab."""

from __future__ import annotations

import base64
import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import pytest

from core.config import AppConfig, load_app_config, save_app_config
from core.credentials import AccountStore, dpapi_decrypt, dpapi_encrypt
from core.launcher import (
    GameStartPayload,
    LocalLaunchSocketServer,
    PortInUseError,
    parse_game_start_payload,
)
from core.patcher import (
    PatchError,
    build_patch_items,
    decode_vsn_bytes,
    encode_vsn_bytes,
    fetch_latest_server_version,
    parse_patch_readme,
    parse_version_info,
    read_client_version,
    run_patch,
    safe_extract_zip,
    write_client_version,
)
from core.playtime import (
    OnlineTimeTracker,
    RunningGameProcess,
    format_korean_duration,
)
from core.window_position import GameWindowInfo, GameWindowPositionManager


# ---------------------------------------------------------------------------
# 1. Config & DPAPI Credential Store
# ---------------------------------------------------------------------------


def test_launcher_config_roundtrip_and_legacy_default(tmp_path: Path) -> None:
    legacy_path = tmp_path / "legacy.json"
    legacy_path.write_text('{"game_dir": "C:/Gersang"}', encoding="utf-8")
    loaded_legacy = load_app_config(legacy_path)
    assert loaded_legacy.launcher.server == "main"
    assert loaded_legacy.launcher.client_paths["main"] == ["", "", ""]

    cfg = AppConfig()
    cfg.launcher.server = "test"
    cfg.launcher.selected_slot = 1
    cfg.launcher.client_paths["test"] = [r"C:\G1", r"C:\G2", ""]
    cfg.launcher.last_account_id = "my_id"
    cfg.launcher.delete_patch_temp = False
    cfg.launcher.patch_all_clients = False

    out_path = tmp_path / "config.json"
    save_app_config(cfg, out_path)
    reloaded = load_app_config(out_path)
    assert reloaded.launcher.server == "test"
    assert reloaded.launcher.selected_slot == 1
    assert reloaded.launcher.client_paths["test"] == [r"C:\G1", r"C:\G2", ""]
    assert reloaded.launcher.last_account_id == "my_id"
    assert reloaded.launcher.delete_patch_temp is False
    assert reloaded.launcher.patch_all_clients is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI test")
def test_dpapi_encrypt_decrypt_roundtrip_and_vault(tmp_path: Path) -> None:
    secret = "Gersang!Pass@2026#한글"
    enc = dpapi_encrypt(secret)
    assert enc and secret not in enc
    assert dpapi_decrypt(enc) == secret

    vault_path = tmp_path / "accounts.json"
    store = AccountStore(vault_path)
    entry = store.upsert_account("hero01", secret, nickname="본캐", preferred_server="main")
    assert entry.has_password is True
    assert store.get_password("hero01") == secret

    # Ensure plaintext password is never written to disk
    raw_json = vault_path.read_text(encoding="utf-8")
    assert secret not in raw_json

    # Updating nickname with password=None preserves encrypted password
    store.upsert_account("hero01", None, nickname="증장본캐", preferred_server="test")
    reloaded = AccountStore(vault_path)
    acc = reloaded.get_account("hero01")
    assert acc is not None
    assert acc.nickname == "증장본캐"
    assert acc.preferred_server == "test"
    assert reloaded.get_password("hero01") == secret

    assert reloaded.remove_account("hero01") is True
    assert reloaded.list_accounts() == []


# ---------------------------------------------------------------------------
# 2. Official Gersang Patcher (vsn.dat, readme, TSV, zip-slip, mock CDN E2E)
# ---------------------------------------------------------------------------


def test_vsn_dat_ones_complement_roundtrip(tmp_path: Path) -> None:
    for version in (0, 1, 34099, 34100, 34255, 99999):
        raw = encode_vsn_bytes(version)
        assert len(raw) == 4
        assert decode_vsn_bytes(raw) == version

    write_client_version(tmp_path, 34210)
    assert read_client_version(tmp_path) == 34210


def test_parse_patch_readme_and_version_info() -> None:
    readme = (
        "-2026.12.01-\r\n"
        "[거상 패치 V34102]\r\n"
        "1. 신규 던전 추가\r\n"
        "2. 오류 수정\r\n"
        "-2026.11.24-\r\n"
        "[거상 패치 V34101]\r\n"
        "1. 밸런스 패치\r\n"
    )
    notes = parse_patch_readme(readme)
    assert len(notes) == 2
    assert notes[0].version == 34102
    assert notes[0].date == "2026.12.01"
    assert "신규 던전" in notes[0].body
    assert notes[1].version == 34101

    tsv = (
        "; comment line\n"
        "# another comment\n"
        "1\tGersang.exe.gsz\tGersang.exe\t\\\t0\t0\tABCD\t0\n"
        "2\tvsn.dat.gsz\tvsn.dat\tOnline\\\t0\t0\tEF01\t0\n"
    )
    rows = parse_version_info(34102, tsv)
    assert len(rows) == 2
    assert rows[0].zip_file_name == "Gersang.exe.gsz"
    assert rows[1].relative_dir == "Online\\"


def test_safe_extract_zip_blocks_zip_slip(tmp_path: Path) -> None:
    evil_zip = tmp_path / "evil.gsz"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", b"pwned")

    dest = tmp_path / "client"
    dest.mkdir()
    with pytest.raises(PatchError):
        safe_extract_zip(evil_zip, [dest])
    assert not (tmp_path / "outside.txt").exists()


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_end_to_end_multi_client_patch_against_mock_cdn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    readme_cp949 = (
        "-2026.12.08-\r\n[거상 패치 V34103]\r\n예정 패치(미게시)\r\n"
        "-2026.12.01-\r\n[거상 패치 V34102]\r\n최신 게시 패치\r\n"
        "-2026.11.25-\r\n[거상 패치 V34101]\r\n이전 패치\r\n"
    ).encode("cp949")

    info_34101 = (
        "; v34101\n"
        "1\tvsn.dat.gsz\tvsn.dat\tOnline\\\t0\t0\t0\t0\n"
        "2\tdata1.bin.gsz\tdata1.bin\tData\\\t0\t0\t0\t0\n"
    ).encode("cp949")
    info_34102 = (
        "; v34102\n"
        "1\tdata1.bin.gsz\tdata1.bin\tData\\\t0\t0\t0\t0\n"
        "2\tRun.exe.gsz\tRun.exe\t\\\t0\t0\t0\t0\n"
        "3\tvsn.dat.gsz\tvsn.dat\tOnline\\\t0\t0\t0\t0\n"
    ).encode("cp949")

    routes: dict[str, bytes] = {
        "/Gersang_Server/Client_Readme/readme.txt": readme_cp949,
        # V34103 intentionally absent (404) to verify fallback to V34102
        "/Gersang_Server/Client_info_File/34101": info_34101,
        "/Gersang_Server/Client_info_File/34102": info_34102,
        "/Gersang_Server/Client_Patch_File/Data/data1.bin.gsz": _make_zip_bytes(
            {"data1.bin": b"NEW_DATA_V34102"}
        ),
        "/Gersang_Server/Client_Patch_File/Run.exe.gsz": _make_zip_bytes(
            {"Run.exe": b"RUN_EXE_V34102"}
        ),
        "/Gersang_Server/Client_Patch_File/Online/vsn.dat.gsz": _make_zip_bytes(
            {"vsn.dat": encode_vsn_bytes(34102)}
        ),
    }

    class _FakeResponse:
        def __init__(self, data: bytes) -> None:
            self._buf = io.BytesIO(data)
            self.status = 200
            self.headers = {"Content-Length": str(len(data))}

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_urlopen(req: object, timeout: float = 15.0) -> _FakeResponse:
        url = req.full_url if hasattr(req, "full_url") else str(req)
        path = urllib.parse.urlparse(url).path
        data = routes.get(path)
        if data is None:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return _FakeResponse(data)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    cdn_base = "http://mock.gersang.local"
    latest, notes = fetch_latest_server_version("main", cdn_base=cdn_base)
    assert latest == 34102
    assert len(notes) == 3

    client1 = tmp_path / "Client1"
    client2 = tmp_path / "Client2"
    write_client_version(client1, 34100)
    write_client_version(client2, 34100)

    # Verify deduplication and that Online/vsn.dat.gsz is ordered last
    items = build_patch_items(
        "main", 34100, 34102, [client1, client2], tmp_path / "tmp_check", cdn_base=cdn_base
    )
    assert len(items) == 3  # data1.bin.gsz & vsn.dat.gsz deduplicated across 34101/34102
    assert items[-1].is_vsn is True

    seen_stages: list[str] = []
    result = run_patch(
        "main",
        [client1, client2],
        delete_temp=True,
        cdn_base=cdn_base,
        on_progress=lambda p: seen_stages.append(p.stage),
        check_running=False,
    )
    assert result.already_up_to_date is False
    assert result.previous_version == 34100
    assert result.latest_version == 34102
    assert result.applied_files == 3
    assert "done" in seen_stages

    for cdir in (client1, client2):
        assert read_client_version(cdir) == 34102
        assert (cdir / "Data" / "data1.bin").read_bytes() == b"NEW_DATA_V34102"
        assert (cdir / "Run.exe").read_bytes() == b"RUN_EXE_V34102"

    # PatchTemp deleted cleanly
    assert not (client1 / "PatchTemp").exists()

    # Re-running reports already up to date
    second = run_patch(
        "main", [client1, client2], cdn_base=cdn_base, check_running=False
    )
    assert second.already_up_to_date is True


# ---------------------------------------------------------------------------
# 3. Local RFC-6455 WebSocket 1818 Bridge
# ---------------------------------------------------------------------------


def test_parse_game_start_payload_and_redacted_repr() -> None:
    p3 = parse_game_start_payload("main\tuser01\tSECRET_TOKEN_123")
    assert p3 == GameStartPayload(user_id="user01", pw_token="SECRET_TOKEN_123", account_id=None)
    assert p3.to_command_args() == "user01\tSECRET_TOKEN_123"
    assert "SECRET_TOKEN_123" not in repr(p3)

    p4 = parse_game_start_payload("main\tuser01\tTOK999\tACC777\r\n")
    assert p4 == GameStartPayload(user_id="user01", pw_token="TOK999", account_id="ACC777")
    assert p4.to_command_args() == "user01\tTOK999\tACC777"

    assert parse_game_start_payload("bad_payload") is None


def _build_masked_ws_text_frame(text: str) -> bytes:
    data = text.encode("utf-8")
    mask = b"\x12\x34\x56\x78"
    header = bytearray([0x81])
    if len(data) < 126:
        header.append(0x80 | len(data))
    else:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", len(data)))
    header.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    return bytes(header) + masked


def test_local_launch_websocket_handshake_and_payload_receive() -> None:
    ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
    ).decode("ascii")

    req = (
        "GET / HTTP/1.1\r\n"
        "Host: 127.0.0.1:1818\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    ws_frame = _build_masked_ws_text_frame("main\tgersang_user\tONE_TIME_TOKEN\tSUB1")

    class _InMemorySocket:
        def __init__(self, incoming: bytes) -> None:
            self._in = io.BytesIO(incoming)
            self.sent = bytearray()

        def settimeout(self, _timeout: float) -> None:
            return None

        def recv(self, n: int) -> bytes:
            return self._in.read(n)

        def sendall(self, data: bytes) -> None:
            self.sent.extend(data)

    fake_conn = _InMemorySocket(req + ws_frame)
    server = LocalLaunchSocketServer(host="127.0.0.1", port=0)
    payload = server._handle_client_socket(fake_conn, deadline=time.monotonic() + 5.0)

    assert payload is not None
    assert payload.user_id == "gersang_user"
    assert payload.pw_token == "ONE_TIME_TOKEN"
    assert payload.account_id == "SUB1"

    raw_sent = bytes(fake_conn.sent)
    http_head, ws_replies = raw_sent.split(b"\r\n\r\n", 1)
    head_text = http_head.decode("ascii")
    assert "101 Switching Protocols" in head_text
    assert expected_accept in head_text
    # Server replies with unmasked text frame "OK" (0x81 0x02 OK) + close frame (0x88 0x00)
    assert ws_replies.startswith(b"\x81\x02OK")
    assert b"\x88\x00" in ws_replies


def test_local_launch_socket_detects_port_conflict() -> None:
    blocker = LocalLaunchSocketServer(host="127.0.0.1", port=0)
    port = blocker.bind()
    try:
        second = LocalLaunchSocketServer(host="127.0.0.1", port=port)
        with pytest.raises(PortInUseError):
            second.bind()
    finally:
        blocker.close()


# ---------------------------------------------------------------------------
# 4. Offscreen PyQt6 UI Smoke Tests (LauncherTab & OverlayWindow)
# ---------------------------------------------------------------------------


def test_launcher_tab_and_overlay_window_offscreen(tmp_path: Path) -> None:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PyQt6.QtWidgets import QApplication
    from ui.launcher_tab import (
        AccountManagerDialog,
        LauncherTab,
        OtpInputDialog,
        PatchNotesDialog,
    )
    from ui.overlay import OverlayWindow
    from core.patcher import PatchNoteEntry

    app = QApplication.instance() or QApplication([])
    assert app is not None

    cfg = AppConfig(db_path=str(tmp_path / "test.db"))
    cfg_path = tmp_path / "config.json"
    acc_path = tmp_path / "accounts.json"

    tab = LauncherTab(config=cfg, config_path=cfg_path, accounts_path=acc_path)
    assert tab._srv_btns["main"].isChecked() is True
    assert tab._slot_btns[0].isChecked() is True
    tab.shutdown()
    tab.close()

    # Dialog smoke tests
    store = AccountStore(acc_path)
    acc_dlg = AccountManagerDialog(store)
    acc_dlg.close()

    from PyQt6.QtWidgets import QDialog

    otp_dlg = OtpInputDialog("tester", cooldown_sec=1, error_hint="테스트 오류")
    assert otp_dlg._ok_btn.isEnabled() is False
    # Typing 8 digits during cooldown does NOT submit prematurely; once cooldown expires it auto-submits!
    otp_dlg._otp_edit.setText("87654321")
    assert otp_dlg.result() != QDialog.DialogCode.Accepted
    otp_dlg._tick_cooldown()
    assert otp_dlg.result() == QDialog.DialogCode.Accepted
    assert otp_dlg.otp_code == "87654321"
    otp_dlg.close()

    otp_auto = OtpInputDialog("tester", cooldown_sec=0)
    otp_auto._otp_edit.setText("1234567")
    assert otp_auto.result() != QDialog.DialogCode.Accepted
    otp_auto._otp_edit.setText("12345678")
    assert otp_auto.result() == QDialog.DialogCode.Accepted
    assert otp_auto.otp_code == "12345678"
    otp_auto.close()

    notes_dlg = PatchNotesDialog("본섭", [PatchNoteEntry("2026.12.01", 34102, "패치 내용")])
    assert "V34102" in notes_dlg._body.toPlainText()
    notes_dlg.close()

    # Full OverlayWindow integration check
    win = OverlayWindow(config=cfg, config_path=cfg_path)
    tab_titles = [win._tabs.tabText(i) for i in range(win._tabs.count())]
    assert "접속 · 패치" in tab_titles
    assert len(tab_titles) == 6
    assert win._launcher_tab._chk_remember_win_pos.isChecked() is True
    win.close()


# ---------------------------------------------------------------------------
# 5. Game Windowed-Mode Position Auto-Remember & Restore
# ---------------------------------------------------------------------------


class _FakeWindowBackend:
    def __init__(self, bounds: tuple[int, int, int, int] = (0, 0, 1920, 1080)) -> None:
        self.windows: list[GameWindowInfo] = []
        self.moved_calls: list[tuple[int, int, int]] = []
        self.bounds = bounds

    def list_game_windows(self, _target_process: str) -> list[GameWindowInfo]:
        return list(self.windows)

    def move_window(self, hwnd: int, x: int, y: int) -> bool:
        self.moved_calls.append((hwnd, x, y))
        for i, w in enumerate(self.windows):
            if w.hwnd == hwnd:
                self.windows[i] = GameWindowInfo(
                    hwnd=w.hwnd,
                    pid=w.pid,
                    process_name=w.process_name,
                    exe_path=w.exe_path,
                    title=w.title,
                    x=x,
                    y=y,
                    width=w.width,
                    height=w.height,
                    is_minimized=w.is_minimized,
                    is_maximized=w.is_maximized,
                    is_fullscreen=w.is_fullscreen,
                )
                return True
        return False

    def get_virtual_screen_bounds(self) -> tuple[int, int, int, int]:
        return self.bounds


def test_window_position_auto_remember_relaunch_restore_and_multi_client(tmp_path: Path) -> None:
    backend = _FakeWindowBackend(bounds=(0, 0, 1920, 1080))
    persisted: list[dict[str, list[int]]] = []

    mgr = GameWindowPositionManager(
        enabled=True,
        backend=backend,
        on_positions_changed=lambda d: persisted.append(d),
        settle_sec=1.0,
        startup_grace_sec=3.0,
    )

    exe1 = r"C:\AKInteractive\Gersang\Gersang.exe"
    exe2 = r"C:\AKInteractive\Gersang2\Gersang.exe"

    # 1) First launch of Client 1 at (150, 80) -> settles after 1.0s and auto-remembers
    backend.windows = [
        GameWindowInfo(1001, 500, "Gersang.exe", exe1, "거상", 150, 80, 1024, 768),
    ]
    assert mgr.sync(now=10.0) == []
    assert not persisted
    assert mgr.sync(now=11.1) == []
    assert persisted  # auto-saved after settling

    # 2) User drags Client 1 to (420, 110) and stops for > 1.0s -> remembered!
    backend.windows[0] = GameWindowInfo(1001, 500, "Gersang.exe", exe1, "거상", 420, 110, 1024, 768)
    mgr.sync(now=15.0)
    mgr.sync(now=16.2)
    key1 = os.path.normcase(os.path.abspath(exe1))
    assert mgr.saved_positions[key1] == [420, 110]

    # 3) Minimized or fullscreen window NEVER corrupts saved windowed coords!
    backend.windows[0] = GameWindowInfo(
        1001, 500, "Gersang.exe", exe1, "거상", -32000, -32000, 1024, 768, is_minimized=True
    )
    mgr.sync(now=18.0)
    mgr.sync(now=20.0)
    assert mgr.saved_positions[key1] == [420, 110]

    # 4) Game closes and relaunches with new HWND 2002 at default (0, 0) -> auto-restored to (420, 110)!
    backend.windows = []
    mgr.sync(now=25.0)

    backend.windows = [
        GameWindowInfo(2002, 600, "Gersang.exe", exe1, "거상", 0, 0, 1024, 768),
    ]
    moved = mgr.sync(now=30.0)
    assert moved == [(key1, 420, 110)]
    assert (backend.windows[0].x, backend.windows[0].y) == (420, 110)

    # 5) If DirectX init resets window back to (0, 0) within startup grace -> re-applied automatically!
    backend.windows[0] = GameWindowInfo(2002, 600, "Gersang.exe", exe1, "거상", 0, 0, 1024, 768)
    moved_retry = mgr.sync(now=31.0)
    assert moved_retry == [(key1, 420, 110)]

    # 6) Multi-client: Client 2 gets its own independent saved position via save_current_positions()
    backend.windows.append(
        GameWindowInfo(2003, 601, "Gersang.exe", exe2, "거상", 860, 140, 1024, 768)
    )
    saved_list = mgr.save_current_positions()
    key2 = os.path.normcase(os.path.abspath(exe2))
    assert len(saved_list) == 2
    assert mgr.saved_positions[key2] == [860, 140]

    # 7) Config JSON roundtrip preserves saved_window_positions & remember_game_window_pos
    cfg = AppConfig()
    cfg.launcher.remember_game_window_pos = True
    cfg.launcher.saved_window_positions = mgr.saved_positions
    cfg_path = tmp_path / "winpos_cfg.json"
    save_app_config(cfg, cfg_path)
    reloaded = load_app_config(cfg_path)
    assert reloaded.launcher.remember_game_window_pos is True
    assert reloaded.launcher.saved_window_positions[key1] == [420, 110]
    assert reloaded.launcher.saved_window_positions[key2] == [860, 140]

    # 8) Disconnected secondary monitor clamping keeps restored window visible on primary desktop
    backend.bounds = (0, 0, 1920, 1080)
    mgr_off = GameWindowPositionManager(
        enabled=True,
        backend=backend,
        saved_positions={key1: [2500, 90]},
    )
    backend.windows = [GameWindowInfo(3003, 700, "Gersang.exe", exe1, "거상", 0, 0, 1024, 768)]
    clamped_moves = mgr_off.sync(now=50.0)
    assert clamped_moves == [(key1, 1800, 90)]  # 1920 - 120 = 1800 (remains reachable!)


# ---------------------------------------------------------------------------
# 6. Character / Client Online Elapsed-Time Tracker
# ---------------------------------------------------------------------------


def test_online_time_tracker_process_char_login_and_mini_hud(tmp_path: Path) -> None:
    assert format_korean_duration(42) == "42초"
    assert format_korean_duration(125) == "2분"
    assert format_korean_duration(3600 + 15 * 60 + 8) == "1시간 15분"

    procs: list[RunningGameProcess] = []
    tracker = OnlineTimeTracker(
        process_lister=lambda _q: list(procs),
        poll_interval_sec=0.2,
    )

    # 1) No game running -> 미접속
    s0 = tracker.snapshot(now=10_000.0, force_poll=True)
    assert s0.is_connected is False
    assert s0.formatted_short == "미접속"

    # 2) Gersang.exe already running for 1 hour 23 minutes before app opened
    procs.append(RunningGameProcess(pid=4321, name="Gersang.exe", started_at=10_000.0 - 4980.0))
    s1 = tracker.snapshot(now=10_000.0, force_poll=True)
    assert s1.is_connected is True
    assert s1.formatted_short == "1시간 23분"
    assert "Gersang.exe" in s1.source_label

    # 3) Live character login packet updates timer to character login timestamp
    tracker.on_character_login("샤빠", timestamp=9_700.0)
    s2 = tracker.snapshot(now=10_000.0)
    assert s2.formatted_short == "5분"
    assert "샤빠" in s2.source_label

    # 4) Manual reset to now -> 0초, restore to process start -> 1시간 23분
    tracker.reset_to_now(now=10_000.0)
    assert tracker.snapshot(now=10_030.0).formatted_short == "30초"
    tracker.reset_to_process_start()
    assert tracker.snapshot(now=10_000.0).formatted_short == "1시간 23분"

    # 5) Game exits -> resets cleanly to 미접속
    procs.clear()
    s_off = tracker.snapshot(now=10_100.0, force_poll=True)
    assert s_off.is_connected is False
    assert s_off.formatted_short == "미접속"

    # 6) Offscreen OverlayWindow integration (title bar pill + Mini HUD chip)
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PyQt6.QtWidgets import QApplication
    from ui.overlay import OverlayWindow

    app = QApplication.instance() or QApplication([])
    assert app is not None
    cfg = AppConfig(db_path=str(tmp_path / "online.db"))
    cfg.overlay.mini_hud_fields = ["online_time", "elapsed"]
    win = OverlayWindow(config=cfg, config_path=tmp_path / "cfg.json")
    try:
        win._online_tracker = OnlineTimeTracker(
            process_lister=lambda _q: [
                RunningGameProcess(pid=7777, name="Gersang.exe", started_at=time.time() - 5115.0)
            ]
        )
        win._refresh_analytics_views()
        assert "1시간 25분" in win._btn_online_time.text()
        assert "🕒 접속 1시간 25분" in win._mini_summary_label.text()
    finally:
        win.close()


def test_webengine_lazy_load_and_auto_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PyQt6.QtCore import QObject, QUrl, pyqtSignal
    from PyQt6.QtWidgets import QApplication, QWidget
    import ui.launcher_tab as lt

    app = QApplication.instance() or QApplication([])
    assert app is not None

    # Config roundtrip for auto_release_webview_after_launch
    cfg = AppConfig(db_path=str(tmp_path / "lazy.db"))
    assert cfg.launcher.auto_release_webview_after_launch is True
    cfg.launcher.auto_release_webview_after_launch = False
    cfg_path = tmp_path / "config.json"
    save_app_config(cfg, cfg_path)
    assert load_app_config(cfg_path).launcher.auto_release_webview_after_launch is False

    cfg.launcher.auto_release_webview_after_launch = True
    tab = lt.LauncherTab(
        config=cfg, config_path=cfg_path, accounts_path=tmp_path / "acc.json"
    )
    # 1) On startup, WebEngine is NOT loaded!
    assert tab.is_webengine_loaded is False
    assert tab._btn_release_web.isEnabled() is False
    assert "대기" in tab._lbl_web_mem_state.text()

    events: list[str] = []

    class _FakeProfile(QObject):
        def __init__(self, name: str, parent: QObject | None = None) -> None:
            super().__init__(parent)
            events.append(f"profile_init:{name}")

        def setPersistentStoragePath(self, _p: str) -> None:
            return None

        def setCachePath(self, _p: str) -> None:
            return None

        def deleteLater(self) -> None:
            events.append("profile_deleted")
            super().deleteLater()

    class _FakePage(QObject):
        js_alert_received = pyqtSignal(str)

        def __init__(self, _prof: QObject, parent: QObject | None = None) -> None:
            super().__init__(parent)
            events.append("page_init")

        def deleteLater(self) -> None:
            events.append("page_deleted")
            super().deleteLater()

    class _FakeView(QWidget):
        loadFinished = pyqtSignal(bool)
        urlChanged = pyqtSignal(QUrl)

        def __init__(self, parent: QWidget | None = None) -> None:
            super().__init__(parent)
            self._url = QUrl()
            events.append("view_init")

        def setPage(self, _page: QObject) -> None:
            return None

        def url(self) -> QUrl:
            return self._url

        def setUrl(self, u: QUrl) -> None:
            self._url = u

        def stop(self) -> None:
            events.append("view_stopped")

        def deleteLater(self) -> None:
            events.append("view_deleted")
            super().deleteLater()

    monkeypatch.setattr(lt, "_load_webengine_classes", lambda: (_FakeView, _FakeProfile, _FakePage))

    # 2) Demand-loading via _ensure_webengine creates view/page/profile once
    assert tab._ensure_webengine() is True
    assert tab.is_webengine_loaded is True
    assert tab._btn_release_web.isEnabled() is True
    assert "활성" in tab._lbl_web_mem_state.text()
    assert events == ["profile_init:gersang_web", "page_init", "view_init"]

    # 3) Auto-release respects open drawer, then releases cleanly when drawer is hidden
    tab._web_drawer.setVisible(True)
    tab._auto_release_webengine_if_idle()
    assert tab.is_webengine_loaded is True  # kept alive while user has drawer open

    tab._web_drawer.setVisible(False)
    tab._auto_release_webengine_if_idle()
    assert tab.is_webengine_loaded is False
    assert tab._btn_release_web.isEnabled() is False
    assert "view_stopped" in events
    assert "view_deleted" in events
    assert "page_deleted" in events
    tab.shutdown()
    tab.close()


