"""'접속 · 패치' tab: Gersang web login, 127.0.0.1:1818 game launch, and official CDN patcher."""

from __future__ import annotations

import importlib.util
import json
import logging
import os
from pathlib import Path
import threading
import urllib.parse
from typing import Any

from PyQt6.QtCore import QRegularExpression, Qt, QThread, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QRegularExpressionValidator
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.config import AppConfig, DEFAULT_CONFIG_PATH, save_app_config
from core.credentials import AccountStore, CredentialError, DEFAULT_ACCOUNTS_PATH
from core.launcher import (
    DEFAULT_LAUNCH_HOST,
    DEFAULT_LAUNCH_PORT,
    GameStartPayload,
    LaunchCancelledError,
    LaunchError,
    LocalLaunchSocketServer,
    is_client_dir_running,
    launch_run_exe,
)
from core.patcher import (
    PatchCancelledError,
    PatchError,
    PatchNoteEntry,
    PatchProgress,
    PatchResult,
    SERVERS,
    detect_install_path,
    fetch_latest_server_version,
    read_client_version,
    run_patch,
    validate_client_dir,
)
from core.window_position import GameWindowPositionManager
from ui.styles import DARK_DIALOG_STYLESHEET

logger = logging.getLogger(__name__)

GERSANG_HOME_URL = "https://www.gersang.co.kr/main/index.gs"
GERSANG_LOGIN_URL = "https://www.gersang.co.kr/member/login.gs"
GERSANG_LOGOUT_URL = "https://www.gersang.co.kr/member/logoutProc.gs"

# Check availability without importing heavy Qt6WebEngineCore.dll at app startup
WEBENGINE_AVAILABLE: bool = importlib.util.find_spec("PyQt6.QtWebEngineWidgets") is not None
_WEBENGINE_CACHE: tuple[Any, Any, Any] | None = None  # (QWebEngineView, QWebEngineProfile, _GersangWebPage)


def _webengine_enabled() -> bool:
    return WEBENGINE_AVAILABLE and os.environ.get("QT_QPA_PLATFORM") != "offscreen"


def _load_webengine_classes() -> tuple[Any, Any, Any] | None:
    """Lazily import PyQt6 WebEngine classes on first login/launch use (saves ~250MB RAM at startup)."""
    global _WEBENGINE_CACHE, WEBENGINE_AVAILABLE
    if _WEBENGINE_CACHE is not None:
        return _WEBENGINE_CACHE
    if not _webengine_enabled():
        return None
    try:
        from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
        from PyQt6.QtWebEngineWidgets import QWebEngineView

        class _GersangWebPage(QWebEnginePage):  # type: ignore[misc]
            js_alert_received = pyqtSignal(str)

            def javaScriptAlert(self, securityOrigin: QUrl, msg: str) -> None:
                logger.info("Gersang web JS alert: %s", msg)
                self.js_alert_received.emit(str(msg or ""))

            def javaScriptConfirm(self, securityOrigin: QUrl, msg: str) -> bool:
                logger.info("Gersang web JS confirm: %s", msg)
                self.js_alert_received.emit(str(msg or ""))
                return True

        _WEBENGINE_CACHE = (QWebEngineView, QWebEngineProfile, _GersangWebPage)
        return _WEBENGINE_CACHE
    except Exception as exc:
        logger.warning("Failed to lazily load PyQt6-WebEngine: %s", exc)
        WEBENGINE_AVAILABLE = False
        return None


def _show_dark_message(
    parent: QWidget,
    title: str,
    text: str,
    *,
    icon: QMessageBox.Icon = QMessageBox.Icon.Information,
) -> None:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(icon)
    box.setStyleSheet(DARK_DIALOG_STYLESHEET)
    box.exec()


# ---------------------------------------------------------------------------
# Background QThread Workers
# ---------------------------------------------------------------------------


class _VersionCheckWorker(QThread):
    finished_ok = pyqtSignal(str, int, list)  # server, latest_version, list[PatchNoteEntry]
    failed = pyqtSignal(str, str)  # server, error_message

    def __init__(self, server: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._server = server

    def run(self) -> None:
        try:
            latest, notes = fetch_latest_server_version(self._server)
            self.finished_ok.emit(self._server, latest, notes)
        except Exception as exc:
            self.failed.emit(self._server, str(exc))


class _PatchWorker(QThread):
    progress_updated = pyqtSignal(object)  # PatchProgress
    finished_ok = pyqtSignal(object)  # PatchResult
    cancelled = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(
        self,
        server: str,
        target_dirs: list[str],
        *,
        latest_version: int | None = None,
        delete_temp: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._server = server
        self._target_dirs = list(target_dirs)
        self._latest_version = latest_version
        self._delete_temp = delete_temp
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        try:
            result = run_patch(
                self._server,
                self._target_dirs,
                latest_version=self._latest_version,
                delete_temp=self._delete_temp,
                cancel_event=self._cancel_event,
                on_progress=lambda p: self.progress_updated.emit(p),
            )
            self.finished_ok.emit(result)
        except PatchCancelledError as exc:
            self.cancelled.emit(str(exc))
        except Exception as exc:
            self.failed.emit(str(exc))


class _LaunchSocketWorker(QThread):
    socket_ready = pyqtSignal(int)
    payload_received = pyqtSignal(object)  # GameStartPayload
    cancelled = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(
        self,
        host: str = DEFAULT_LAUNCH_HOST,
        port: int = DEFAULT_LAUNCH_PORT,
        timeout_sec: float = 18.0,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._server = LocalLaunchSocketServer(host=host, port=port)
        self._timeout_sec = timeout_sec

    def request_cancel(self) -> None:
        self._server.cancel()

    def run(self) -> None:
        try:
            bound_port = self._server.bind()
            self.socket_ready.emit(bound_port)
            payload = self._server.wait_for_payload(timeout_sec=self._timeout_sec)
            self.payload_received.emit(payload)
        except LaunchCancelledError as exc:
            self.cancelled.emit(str(exc))
        except Exception as exc:
            self.failed.emit(str(exc))


# ---------------------------------------------------------------------------
# Modal Dialogs (Account Manager / OTP / Patch Notes)
# ---------------------------------------------------------------------------


class AccountManagerDialog(QDialog):
    """Add, edit, and remove saved Gersang accounts (Windows DPAPI encrypted)."""

    def __init__(self, store: AccountStore, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._store = store
        self.setWindowTitle("거상 계정 관리 (DPAPI 암호화 저장)")
        self.setMinimumSize(460, 360)
        self.setStyleSheet(DARK_DIALOG_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        hint = QLabel(
            "비밀번호는 Windows DPAPI(현재 Windows 계정 전용)로 암호화되어 저장되며 평문으로 기록되지 않습니다."
        )
        hint.setObjectName("HintLabel")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self._table = QTableWidget(0, 4)
        self._table.setHorizontalHeaderLabels(["아이디", "별칭", "선호 서버", "비밀번호"])
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        hdr = self._table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self._table.itemSelectionChanged.connect(self._on_row_selected)
        layout.addWidget(self._table, 1)

        form = QFormLayout()
        form.setSpacing(6)
        self._id_edit = QLineEdit()
        self._id_edit.setPlaceholderText("거상 홈페이지 아이디")
        self._pw_edit = QLineEdit()
        self._pw_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_edit.setPlaceholderText("비밀번호 (수정 시 비우면 기존 암호 유지)")
        self._nick_edit = QLineEdit()
        self._nick_edit.setPlaceholderText("표시할 별칭 (선택, 예: 본캐/클라2)")
        self._srv_combo = QComboBox()
        for key in ("main", "test", "inak"):
            self._srv_combo.addItem(SERVERS[key].name, key)

        form.addRow("아이디:", self._id_edit)
        form.addRow("비밀번호:", self._pw_edit)
        form.addRow("별칭:", self._nick_edit)
        form.addRow("선호 서버:", self._srv_combo)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        self._btn_save = QPushButton("저장 / 수정")
        self._btn_save.clicked.connect(self._on_save)
        self._btn_delete = QPushButton("선택 삭제")
        self._btn_delete.clicked.connect(self._on_delete)
        self._btn_new = QPushButton("입력 비우기")
        self._btn_new.clicked.connect(self._clear_form)
        btn_close = QPushButton("닫기")
        btn_close.clicked.connect(self.accept)

        btn_row.addWidget(self._btn_save)
        btn_row.addWidget(self._btn_delete)
        btn_row.addWidget(self._btn_new)
        btn_row.addStretch(1)
        btn_row.addWidget(btn_close)
        layout.addLayout(btn_row)

        self._refresh_table()

    def _refresh_table(self) -> None:
        accounts = self._store.list_accounts()
        self._table.setRowCount(len(accounts))
        for r, acc in enumerate(accounts):
            self._table.setItem(r, 0, QTableWidgetItem(acc.account_id))
            self._table.setItem(r, 1, QTableWidgetItem(acc.nickname or "-"))
            srv_name = SERVERS.get(acc.preferred_server, SERVERS["main"]).name
            srv_item = QTableWidgetItem(srv_name)
            srv_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self._table.setItem(r, 2, srv_item)
            pw_item = QTableWidgetItem("암호화 저장됨" if acc.has_password else "미저장")
            pw_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            pw_item.setForeground(QColor("#4ADE80") if acc.has_password else QColor("#94A3B8"))
            self._table.setItem(r, 3, pw_item)

    def _on_row_selected(self) -> None:
        row = self._table.currentRow()
        if row < 0:
            return
        aid_item = self._table.item(row, 0)
        if aid_item is None:
            return
        acc = self._store.get_account(aid_item.text())
        if acc is None:
            return
        self._id_edit.setText(acc.account_id)
        self._pw_edit.clear()
        self._nick_edit.setText(acc.nickname)
        idx = self._srv_combo.findData(acc.preferred_server)
        if idx >= 0:
            self._srv_combo.setCurrentIndex(idx)

    def _clear_form(self) -> None:
        self._table.clearSelection()
        self._id_edit.clear()
        self._pw_edit.clear()
        self._nick_edit.clear()
        self._srv_combo.setCurrentIndex(0)
        self._id_edit.setFocus()

    def _on_save(self) -> None:
        aid = self._id_edit.text().strip()
        if not aid:
            _show_dark_message(self, "입력 필요", "거상 아이디를 입력해 주세요.", icon=QMessageBox.Icon.Warning)
            return
        pw_text = self._pw_edit.text()
        existing = self._store.get_account(aid)
        pw_arg: str | None = pw_text if pw_text else (None if existing is not None else "")
        try:
            self._store.upsert_account(
                aid,
                pw_arg,
                nickname=self._nick_edit.text().strip(),
                preferred_server=str(self._srv_combo.currentData() or "main"),
            )
        except (ValueError, CredentialError) as exc:
            _show_dark_message(self, "저장 실패", str(exc), icon=QMessageBox.Icon.Critical)
            return
        self._pw_edit.clear()
        self._refresh_table()

    def _on_delete(self) -> None:
        row = self._table.currentRow()
        if row < 0:
            return
        aid_item = self._table.item(row, 0)
        if aid_item is None:
            return
        aid = aid_item.text()
        self._store.remove_account(aid)
        self._clear_form()
        self._refresh_table()


class OtpInputDialog(QDialog):
    """Dark OTP entry modal with 8-digit auto-submit and optional 5-second Gersang retry cooldown."""

    AUTO_SUBMIT_LENGTH = 8

    def __init__(
        self,
        account_id: str,
        *,
        cooldown_sec: int = 0,
        error_hint: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("거상 OTP 인증번호 입력")
        self.setMinimumWidth(330)
        self.setStyleSheet(DARK_DIALOG_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(8)

        lbl = QLabel(f"계정 [{account_id}] 의 OTP 인증번호 8자리를 입력해 주세요.")
        lbl.setWordWrap(True)
        layout.addWidget(lbl)

        if error_hint:
            err_lbl = QLabel(error_hint)
            err_lbl.setStyleSheet("color: #F87171; font-size: 11px;")
            err_lbl.setWordWrap(True)
            layout.addWidget(err_lbl)

        self._otp_edit = QLineEdit()
        self._otp_edit.setPlaceholderText("OTP 8자리 숫자 입력 시 자동 전송")
        self._otp_edit.setMaxLength(self.AUTO_SUBMIT_LENGTH)
        self._otp_edit.setValidator(
            QRegularExpressionValidator(QRegularExpression(r"^\d{0,8}$"), self._otp_edit)
        )
        self._otp_edit.returnPressed.connect(self._on_submit)
        self._otp_edit.textChanged.connect(self._on_text_changed)
        layout.addWidget(self._otp_edit)

        self._buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        self._ok_btn = self._buttons.button(QDialogButtonBox.StandardButton.Ok)
        self._ok_btn.setText("인증")
        self._buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("취소")
        self._buttons.accepted.connect(self._on_submit)
        self._buttons.rejected.connect(self.reject)
        layout.addWidget(self._buttons)

        self._remaining = max(0, int(cooldown_sec))
        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick_cooldown)
        if self._remaining > 0:
            self._ok_btn.setEnabled(False)
            self._ok_btn.setText(f"대기 ({self._remaining}초)")
            self._timer.start()

        self._otp_edit.setFocus()

    def _on_text_changed(self, text: str) -> None:
        if len(text.strip()) >= self.AUTO_SUBMIT_LENGTH and self._ok_btn.isEnabled():
            self._on_submit()

    def _tick_cooldown(self) -> None:
        self._remaining -= 1
        if self._remaining <= 0:
            self._timer.stop()
            self._ok_btn.setEnabled(True)
            self._ok_btn.setText("인증")
            if len(self._otp_edit.text().strip()) >= self.AUTO_SUBMIT_LENGTH:
                self._on_submit()
        else:
            self._ok_btn.setText(f"대기 ({self._remaining}초)")

    def _on_submit(self) -> None:
        if not self._ok_btn.isEnabled():
            return
        if not self._otp_edit.text().strip():
            return
        self.accept()

    @property
    def otp_code(self) -> str:
        return self._otp_edit.text().strip()


class PatchNotesDialog(QDialog):
    """Dark scrollable viewer for official Gersang `readme.txt` patch notes."""

    def __init__(
        self,
        server_name: str,
        notes: list[PatchNoteEntry],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"거상 공식 패치노트 ({server_name})")
        self.setMinimumSize(560, 400)
        self.setStyleSheet(DARK_DIALOG_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._list = QListWidget()
        self._list.setStyleSheet(
            "QListWidget { background-color: #162033; border: 1px solid #334155; border-radius: 5px; }"
            "QListWidget::item { padding: 5px 8px; }"
            "QListWidget::item:selected { background-color: #0284C7; color: #FFFFFF; font-weight: bold; }"
        )
        self._body = QPlainTextEdit()
        self._body.setReadOnly(True)
        self._body.setStyleSheet(
            "QPlainTextEdit { background-color: #162033; color: #F1F5F9; "
            "border: 1px solid #334155; border-radius: 5px; padding: 8px; }"
        )

        self._notes = list(notes)
        for entry in self._notes:
            item = QListWidgetItem(f"V{entry.version}  ({entry.date})")
            self._list.addItem(item)
        self._list.currentRowChanged.connect(self._on_selected)

        splitter.addWidget(self._list)
        splitter.addWidget(self._body)
        splitter.setSizes([170, 380])
        layout.addWidget(splitter, 1)

        btn_close = QPushButton("닫기")
        btn_close.clicked.connect(self.accept)
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        btn_row.addWidget(btn_close)
        layout.addLayout(btn_row)

        if self._notes:
            self._list.setCurrentRow(0)
        else:
            self._body.setPlainText("표시할 패치노트가 없습니다.")

    def _on_selected(self, row: int) -> None:
        if 0 <= row < len(self._notes):
            e = self._notes[row]
            self._body.setPlainText(f"[거상 패치 V{e.version}] ({e.date})\n\n{e.body}")


# ---------------------------------------------------------------------------
# Main '접속 · 패치' Tab Widget
# ---------------------------------------------------------------------------


class LauncherTab(QWidget):
    """Self-contained '접속 · 패치' tab integrating Gersang web login, launch, and CDN patch."""

    client_dir_changed = pyqtSignal(str)

    def __init__(
        self,
        config: AppConfig,
        config_path: Path = DEFAULT_CONFIG_PATH,
        accounts_path: Path = DEFAULT_ACCOUNTS_PATH,
        window_pos_mgr: GameWindowPositionManager | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._config = config
        self._config_path = config_path
        self._store = AccountStore(accounts_path)
        self._window_pos_mgr = window_pos_mgr

        self._server: str = self._config.launcher.server
        self._slot: int = self._config.launcher.selected_slot
        self._latest_versions: dict[str, int] = {}
        self._patch_notes: dict[str, list[PatchNoteEntry]] = {}

        # Active workers
        self._ver_worker: _VersionCheckWorker | None = None
        self._patch_worker: _PatchWorker | None = None
        self._launch_worker: _LaunchSocketWorker | None = None

        # Web login / launch state machine (WebEngine is lazy-loaded on demand!)
        self._web_view: Any = None
        self._web_page: Any = None
        self._web_profile: Any = None
        self._web_release_timer = QTimer(self)
        self._web_release_timer.setSingleShot(True)
        self._web_release_timer.timeout.connect(self._auto_release_webengine_if_idle)
        self._pending_action: str = ""  # "", "login", "launch"
        self._pending_account_id: str = ""
        self._pending_client_dir: str = ""
        self._login_submitted_for_page: bool = False
        self._otp_prompt_active: bool = False
        self._otp_retry_cooldown: int = 0
        self._last_otp_error: str = ""
        self._logged_in_account: str = ""

        self._bootstrap_initial_client_paths()
        self._build_ui()
        self._sync_server_and_slot_ui()
        self._reload_account_combo()

    def _bootstrap_initial_client_paths(self) -> None:
        """Populate empty slot 0 from existing `config.game_dir` or Windows registry."""
        paths = self._config.launcher.client_paths
        for srv_key in ("main", "test", "inak"):
            slots = paths.setdefault(srv_key, ["", "", ""])
            while len(slots) < 3:
                slots.append("")
            if not slots[0]:
                detected = detect_install_path(srv_key)
                if detected:
                    slots[0] = detected
        # Also honor existing config.game_dir if it looks like a real client dir
        gdir = str(self._config.game_dir or "").strip()
        if gdir and Path(gdir).is_dir():
            low = gdir.lower()
            target_srv = "test" if "test" in low else ("inak" if "cheonra" in low or "rnd" in low else "main")
            if not paths[target_srv][0]:
                paths[target_srv][0] = gdir

    def _build_ui(self) -> None:
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(4, 6, 4, 4)
        vbox.setSpacing(6)

        # ===================================================================
        # CARD 1: Server / Client Slot / Account Login & Game Launch
        # ===================================================================
        launch_card = QFrame()
        launch_card.setObjectName("ControlBar")
        l_box = QVBoxLayout(launch_card)
        l_box.setContentsMargins(8, 7, 8, 7)
        l_box.setSpacing(6)

        # Row 1: Server & Client Slot segmented toggles + Path tools
        row1 = QHBoxLayout()
        row1.setSpacing(4)

        lbl_srv = QLabel("서버")
        lbl_srv.setObjectName("SectionTitle")
        row1.addWidget(lbl_srv)

        self._srv_group = QButtonGroup(self)
        self._srv_group.setExclusive(True)
        self._srv_btns: dict[str, QPushButton] = {}
        for key in ("main", "test", "inak"):
            btn = QPushButton(SERVERS[key].name)
            btn.setObjectName("SegBtn")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _c, k=key: self._on_server_selected(k))
            self._srv_group.addButton(btn)
            self._srv_btns[key] = btn
            row1.addWidget(btn)

        row1.addSpacing(6)
        lbl_slot = QLabel("클라")
        lbl_slot.setObjectName("SectionTitle")
        row1.addWidget(lbl_slot)

        self._slot_group = QButtonGroup(self)
        self._slot_group.setExclusive(True)
        self._slot_btns: list[QPushButton] = []
        for idx in range(3):
            btn = QPushButton(f"{idx + 1}클라")
            btn.setObjectName("SegBtn")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _c, i=idx: self._on_slot_selected(i))
            self._slot_group.addButton(btn)
            self._slot_btns.append(btn)
            row1.addWidget(btn)

        row1.addStretch(1)

        self._btn_detect = QPushButton("자동탐색")
        self._btn_detect.setToolTip("Windows 레지스트리에서 거상 설치 경로를 자동으로 찾습니다")
        self._btn_detect.clicked.connect(self._on_auto_detect_path)
        self._btn_browse = QPushButton("폴더 지정")
        self._btn_browse.setToolTip("선택한 클라이언트 슬롯의 설치 폴더를 지정합니다")
        self._btn_browse.clicked.connect(self._on_browse_client_dir)
        row1.addWidget(self._btn_detect)
        row1.addWidget(self._btn_browse)
        l_box.addLayout(row1)

        # Row 2: Active client path + version badge
        row2 = QHBoxLayout()
        row2.setSpacing(6)
        self._lbl_client_path = QLabel("경로: 미지정")
        self._lbl_client_path.setObjectName("SubStatLabel")
        self._lbl_client_ver = QLabel("버전: -")
        self._lbl_client_ver.setStyleSheet(
            "color: #38BDF8; font-size: 11px; font-weight: bold;"
        )
        row2.addWidget(self._lbl_client_path, 1)
        row2.addWidget(self._lbl_client_ver)
        l_box.addLayout(row2)

        # Row 3: Account picker + Login / Game Start / WebView drawer toggle
        row3 = QHBoxLayout()
        row3.setSpacing(5)
        self._acc_combo = QComboBox()
        self._acc_combo.setMinimumWidth(145)
        self._acc_combo.setToolTip("로그인할 거상 계정을 선택하세요")
        self._acc_combo.currentIndexChanged.connect(self._on_account_changed)

        self._btn_manage_acc = QPushButton("계정 관리")
        self._btn_manage_acc.setToolTip("계정 추가/수정/삭제 (비밀번호 Windows DPAPI 암호화 저장)")
        self._btn_manage_acc.clicked.connect(self._open_account_manager)

        self._btn_login = QPushButton("로그인")
        self._btn_login.setObjectName("PrimaryBtn")
        self._btn_login.setToolTip("선택한 계정으로 거상 공식 홈페이지에 로그인합니다")
        self._btn_login.clicked.connect(self._on_login_clicked)

        self._btn_launch = QPushButton("▶ 게임 실행")
        self._btn_launch.setObjectName("StartBtn")
        self._btn_launch.setToolTip("선택한 계정·서버·클라이언트로 로그인 후 거상 Run.exe를 실행합니다")
        self._btn_launch.clicked.connect(self._on_launch_clicked)

        self._btn_logout = QPushButton("로그아웃")
        self._btn_logout.setToolTip("현재 웹 세션에서 로그아웃합니다")
        self._btn_logout.clicked.connect(self._on_logout_clicked)

        self._btn_toggle_web = QPushButton("웹뷰")
        self._btn_toggle_web.setCheckable(True)
        self._btn_toggle_web.setToolTip("내장 거상 홈페이지 웹뷰를 펼치거나 접습니다 (본인인증 시 자동 표시)")
        self._btn_toggle_web.toggled.connect(self._on_toggle_webview)

        row3.addWidget(self._acc_combo, 1)
        row3.addWidget(self._btn_manage_acc)
        row3.addWidget(self._btn_login)
        row3.addWidget(self._btn_launch)
        row3.addWidget(self._btn_logout)
        row3.addWidget(self._btn_toggle_web)
        l_box.addLayout(row3)

        # Row 4: Live launch status line
        self._lbl_launch_status = QLabel("● 대기 중 · 계정을 추가하거나 선택 후 [▶ 게임 실행]을 누르세요.")
        self._lbl_launch_status.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self._lbl_launch_status.setWordWrap(True)
        l_box.addWidget(self._lbl_launch_status)

        # Row 5: Game Windowed-Mode Position Auto-Remember & Restore
        win_row = QHBoxLayout()
        win_row.setSpacing(6)
        self._chk_remember_win_pos = QCheckBox("창모드 위치 자동 기억·복원")
        self._chk_remember_win_pos.setChecked(self._config.launcher.remember_game_window_pos)
        self._chk_remember_win_pos.setToolTip(
            "거상 창모드를 원하는 위치에 두면 자동 기억하고, 다음 실행 시 기존 위치로 자동 이동합니다."
        )
        self._chk_remember_win_pos.toggled.connect(self._on_remember_win_pos_toggled)

        self._lbl_win_pos_summary = QLabel("")
        self._lbl_win_pos_summary.setObjectName("SubStatLabel")

        self._btn_save_win_pos = QPushButton("현재 위치 저장")
        self._btn_save_win_pos.setToolTip("지금 켜져 있는 거상 창의 좌표를 즉시 저장합니다")
        self._btn_save_win_pos.clicked.connect(self._on_save_win_pos_now)

        self._btn_restore_win_pos = QPushButton("위치 복원")
        self._btn_restore_win_pos.setToolTip("지금 켜져 있는 거상 창을 저장된 좌표로 즉시 이동합니다")
        self._btn_restore_win_pos.clicked.connect(self._on_restore_win_pos_now)

        win_row.addWidget(self._chk_remember_win_pos)
        win_row.addWidget(self._lbl_win_pos_summary, 1)
        win_row.addWidget(self._btn_save_win_pos)
        win_row.addWidget(self._btn_restore_win_pos)
        l_box.addLayout(win_row)
        self.refresh_window_pos_ui()

        # Row 6: WebEngine Lazy-Load & Auto-Release (RAM & Stuttering Reduction)
        mem_row = QHBoxLayout()
        mem_row.setSpacing(6)
        self._chk_auto_release_web = QCheckBox("실행 후 웹뷰 자동 해제 (RAM · 스터터링 절감)")
        self._chk_auto_release_web.setChecked(self._config.launcher.auto_release_webview_after_launch)
        self._chk_auto_release_web.setToolTip(
            "평소에는 Chromium 웹뷰를 띄우지 않고, 게임 실행 8초 뒤 자동으로 메모리를 해제합니다."
        )
        self._chk_auto_release_web.toggled.connect(self._on_auto_release_web_toggled)

        self._lbl_web_mem_state = QLabel("웹뷰 대기 (RAM 절감)")
        self._lbl_web_mem_state.setObjectName("SubStatLabel")

        self._btn_release_web = QPushButton("웹뷰 해제")
        self._btn_release_web.setEnabled(False)
        self._btn_release_web.setToolTip("활성화된 내장 Chromium 웹뷰를 즉시 종료해 RAM과 GPU 부하를 해제합니다")
        self._btn_release_web.clicked.connect(
            lambda: self.release_webengine(reason="웹뷰 메모리를 수동으로 해제했습니다.")
        )

        mem_row.addWidget(self._chk_auto_release_web)
        mem_row.addWidget(self._lbl_web_mem_state, 1)
        mem_row.addWidget(self._btn_release_web)
        l_box.addLayout(mem_row)

        vbox.addWidget(launch_card)

        # ===================================================================
        # DRAWER: Collapsible Embedded QWebEngineView (Lazy-Loaded On Demand)
        # ===================================================================
        self._web_drawer = QFrame()
        self._web_drawer.setObjectName("ControlBar")
        web_box = QVBoxLayout(self._web_drawer)
        web_box.setContentsMargins(6, 5, 6, 6)
        web_box.setSpacing(4)

        web_hdr = QHBoxLayout()
        web_hdr.setSpacing(5)
        self._lbl_web_url = QLabel("🌐 https://www.gersang.co.kr")
        self._lbl_web_url.setObjectName("SubStatLabel")
        btn_web_home = QPushButton("홈")
        btn_web_home.setFixedHeight(22)
        btn_web_home.clicked.connect(lambda: self._navigate_web(GERSANG_HOME_URL))
        btn_web_reload = QPushButton("새로고침")
        btn_web_reload.setFixedHeight(22)
        btn_web_reload.clicked.connect(self._reload_web)
        btn_web_release = QPushButton("메모리 해제")
        btn_web_release.setFixedHeight(22)
        btn_web_release.clicked.connect(
            lambda: self.release_webengine(reason="웹뷰 메모리를 해제했습니다.")
        )
        btn_web_hide = QPushButton("접기")
        btn_web_hide.setFixedHeight(22)
        btn_web_hide.clicked.connect(lambda: self._btn_toggle_web.setChecked(False))
        web_hdr.addWidget(self._lbl_web_url, 1)
        web_hdr.addWidget(btn_web_home)
        web_hdr.addWidget(btn_web_reload)
        web_hdr.addWidget(btn_web_release)
        web_hdr.addWidget(btn_web_hide)
        web_box.addLayout(web_hdr)

        self._web_container = QVBoxLayout()
        self._web_container.setContentsMargins(0, 0, 0, 0)
        web_box.addLayout(self._web_container, 1)

        placeholder_msg = (
            "웹뷰 대기 중 (메모리 미사용 · 로그인/실행/웹뷰 열기 시 자동 로드)"
            if _webengine_enabled()
            else "내장 웹뷰가 비활성 상태입니다 (오프스크린 테스트 모드 또는 PyQt6-WebEngine 미설치)."
        )
        self._lbl_web_placeholder = QLabel(placeholder_msg)
        self._lbl_web_placeholder.setObjectName("SubStatLabel")
        self._lbl_web_placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_web_placeholder.setMinimumHeight(90)
        self._web_container.addWidget(self._lbl_web_placeholder)

        self._web_drawer.setVisible(False)
        vbox.addWidget(self._web_drawer, 1)
        self._refresh_webengine_status_ui()

        # ===================================================================
        # CARD 2: Official Client Patcher (CDN Download & Multi-Client Extract)
        # ===================================================================
        patch_card = QFrame()
        patch_card.setObjectName("ControlBar")
        p_box = QVBoxLayout(patch_card)
        p_box.setContentsMargins(8, 7, 8, 7)
        p_box.setSpacing(6)

        p_hdr = QHBoxLayout()
        p_hdr.setSpacing(6)
        lbl_p_title = QLabel("공식 클라이언트 패치")
        lbl_p_title.setObjectName("SectionTitle")
        self._lbl_patch_ver = QLabel("현재 -  ·  서버 미확인")
        self._lbl_patch_ver.setStyleSheet("color: #CBD5E1; font-size: 11px; font-weight: bold;")
        p_hdr.addWidget(lbl_p_title)
        p_hdr.addStretch(1)
        p_hdr.addWidget(self._lbl_patch_ver)
        p_box.addLayout(p_hdr)

        p_btns = QHBoxLayout()
        p_btns.setSpacing(5)
        self._btn_check_ver = QPushButton("버전 확인")
        self._btn_check_ver.setToolTip("거상 공식 패치 CDN에서 최신 버전과 패치노트를 조회합니다")
        self._btn_check_ver.clicked.connect(self._on_check_version)

        self._btn_start_patch = QPushButton("⬇ 패치 시작")
        self._btn_start_patch.setObjectName("StartBtn")
        self._btn_start_patch.setToolTip("최신 패치(.gsz)를 다운로드하여 클라이언트에 적용합니다")
        self._btn_start_patch.clicked.connect(self._on_start_patch)

        self._btn_cancel_patch = QPushButton("■ 중단")
        self._btn_cancel_patch.setObjectName("StopBtn")
        self._btn_cancel_patch.setEnabled(False)
        self._btn_cancel_patch.clicked.connect(self._on_cancel_patch)

        self._btn_patch_notes = QPushButton("패치노트")
        self._btn_patch_notes.setToolTip("거상 공식 패치노트(readme.txt) 보기")
        self._btn_patch_notes.clicked.connect(self._on_open_patch_notes)

        p_btns.addWidget(self._btn_check_ver)
        p_btns.addWidget(self._btn_start_patch)
        p_btns.addWidget(self._btn_cancel_patch)
        p_btns.addStretch(1)
        p_btns.addWidget(self._btn_patch_notes)
        p_box.addLayout(p_btns)

        p_opts = QHBoxLayout()
        p_opts.setSpacing(10)
        self._chk_patch_all = QCheckBox("2·3클라 동시 패치")
        self._chk_patch_all.setChecked(self._config.launcher.patch_all_clients)
        self._chk_patch_all.toggled.connect(self._on_patch_opts_changed)

        self._chk_delete_temp = QCheckBox("패치 후 임시파일(PatchTemp) 삭제")
        self._chk_delete_temp.setChecked(self._config.launcher.delete_patch_temp)
        self._chk_delete_temp.toggled.connect(self._on_patch_opts_changed)

        p_opts.addWidget(self._chk_patch_all)
        p_opts.addWidget(self._chk_delete_temp)
        p_opts.addStretch(1)
        p_box.addLayout(p_opts)

        self._patch_progress = QProgressBar()
        self._patch_progress.setRange(0, 100)
        self._patch_progress.setValue(0)
        self._patch_progress.setFixedHeight(14)
        self._patch_progress.setTextVisible(True)
        self._patch_progress.setStyleSheet(
            "QProgressBar { background-color: rgba(15, 23, 42, 220); border: 1px solid rgba(71, 85, 105, 160); "
            "border-radius: 5px; text-align: center; color: #F8FAFC; font-size: 10px; font-weight: bold; }"
            "QProgressBar::chunk { background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, "
            "stop:0 #0284C7, stop:1 #38BDF8); border-radius: 4px; }"
        )
        p_box.addWidget(self._patch_progress)

        self._lbl_patch_status = QLabel("대기 중 · [버전 확인] 또는 [⬇ 패치 시작]을 누르세요.")
        self._lbl_patch_status.setObjectName("SubStatLabel")
        p_box.addWidget(self._lbl_patch_status)

        vbox.addWidget(patch_card)
        vbox.addStretch(1)

    # -----------------------------------------------------------------------
    # WebEngine Lazy-Load, Teardown & Navigation
    # -----------------------------------------------------------------------

    @property
    def is_webengine_loaded(self) -> bool:
        return self._web_view is not None

    def _refresh_webengine_status_ui(self) -> None:
        loaded = self._web_view is not None
        self._btn_release_web.setEnabled(loaded)
        if loaded:
            self._lbl_web_mem_state.setText("웹뷰 활성")
            self._lbl_web_mem_state.setStyleSheet("color: #38BDF8; font-size: 11px; font-weight: bold;")
        else:
            self._lbl_web_mem_state.setText("웹뷰 대기 (RAM 절감)")
            self._lbl_web_mem_state.setStyleSheet("color: #4ADE80; font-size: 11px;")

    def _on_auto_release_web_toggled(self, checked: bool) -> None:
        self._config.launcher.auto_release_webview_after_launch = checked
        if not checked:
            self._web_release_timer.stop()
        self._save_config_safe()

    def _ensure_webengine(self) -> bool:
        """Lazily create QWebEngineView only when login/launch/webview is requested."""
        self._web_release_timer.stop()
        if self._web_view is not None:
            return True
        classes = _load_webengine_classes()
        if classes is None:
            return False

        web_view_cls, profile_cls, page_cls = classes
        profile_dir = Path(__file__).resolve().parent.parent / "data" / "web_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        self._web_profile = profile_cls("gersang_web", self)
        self._web_profile.setPersistentStoragePath(str(profile_dir / "storage"))
        self._web_profile.setCachePath(str(profile_dir / "cache"))

        self._web_page = page_cls(self._web_profile, self)
        self._web_page.js_alert_received.connect(self._on_web_js_alert)

        self._web_view = web_view_cls(self)
        self._web_view.setPage(self._web_page)
        self._web_view.setMinimumHeight(240)
        self._web_view.loadFinished.connect(self._on_web_load_finished)
        self._web_view.urlChanged.connect(self._on_web_url_changed)
        self._lbl_web_placeholder.setVisible(False)
        self._web_container.addWidget(self._web_view, 1)
        self._refresh_webengine_status_ui()
        return True

    def release_webengine(self, *, reason: str = "") -> bool:
        """Destroy QWebEngineView/Page/Profile in Qt6-safe order to free Chromium RAM & GPU."""
        self._web_release_timer.stop()
        view = self._web_view
        page = self._web_page
        profile = self._web_profile

        had_any = (view is not None) or (page is not None) or (profile is not None)
        self._web_view = None
        self._web_page = None
        self._web_profile = None
        self._logged_in_account = ""
        self._login_submitted_for_page = False

        if self._btn_toggle_web.isChecked():
            self._btn_toggle_web.blockSignals(True)
            self._btn_toggle_web.setChecked(False)
            self._btn_toggle_web.blockSignals(False)
        self._web_drawer.setVisible(False)
        self._lbl_web_placeholder.setVisible(True)
        self._lbl_web_url.setText("🌐 https://www.gersang.co.kr")

        if view is not None:
            try:
                view.stop()
            except Exception:
                pass
            self._web_container.removeWidget(view)
            view.setParent(None)
            view.deleteLater()
        if page is not None:
            page.setParent(None)
            page.deleteLater()
        if profile is not None:
            # Delay profile deletion one tick so QWebEnginePage finishes releasing first
            QTimer.singleShot(50, profile.deleteLater)

        self._refresh_webengine_status_ui()
        if had_any and reason:
            self._set_launch_status(f"● {reason}", "#4ADE80")
        return had_any

    def _auto_release_webengine_if_idle(self) -> None:
        if not self._config.launcher.auto_release_webview_after_launch:
            return
        if self._pending_action or self._otp_prompt_active:
            return
        if self._btn_toggle_web.isChecked() or not self._web_drawer.isHidden():
            return
        self.release_webengine(
            reason="게임 실행 완료 · 웹뷰 메모리 자동 해제됨 (RAM · 스터터링 절감)"
        )

    def _navigate_web(self, url: str) -> None:
        if not self._ensure_webengine() or self._web_view is None:
            return
        self._login_submitted_for_page = False
        self._web_view.setUrl(QUrl(url))

    def _reload_web(self) -> None:
        if self._web_view is not None:
            self._login_submitted_for_page = False
            self._web_view.reload()

    def _on_toggle_webview(self, checked: bool) -> None:
        self._web_drawer.setVisible(checked)
        if checked:
            self._web_release_timer.stop()
            if self._ensure_webengine() and self._web_view is not None and self._web_view.url().isEmpty():
                self._navigate_web(GERSANG_HOME_URL)

    def _on_web_url_changed(self, url: QUrl) -> None:
        text = url.toString()
        self._lbl_web_url.setText(f"🌐 {text}")

    # -----------------------------------------------------------------------
    # Server / Slot / Client Path Management
    # -----------------------------------------------------------------------

    def _current_client_dir(self) -> str:
        slots = self._config.launcher.client_paths.setdefault(self._server, ["", "", ""])
        while len(slots) < 3:
            slots.append("")
        return slots[self._slot].strip()

    def _set_current_client_dir(self, path_str: str) -> None:
        slots = self._config.launcher.client_paths.setdefault(self._server, ["", "", ""])
        while len(slots) < 3:
            slots.append("")
        slots[self._slot] = path_str.strip()
        if self._slot == 0 and path_str.strip():
            self._config.game_dir = path_str.strip()
            self.client_dir_changed.emit(path_str.strip())
        self._save_config_safe()
        self._refresh_client_path_labels()

    def _save_config_safe(self) -> None:
        self._config.launcher.server = self._server
        self._config.launcher.selected_slot = self._slot
        try:
            save_app_config(self._config, self._config_path)
        except Exception as exc:
            logger.warning("Failed to save config.json from LauncherTab: %s", exc)

    def _sync_server_and_slot_ui(self) -> None:
        if self._server in self._srv_btns:
            self._srv_btns[self._server].setChecked(True)
        if 0 <= self._slot < len(self._slot_btns):
            self._slot_btns[self._slot].setChecked(True)
        self._refresh_client_path_labels()

    def _refresh_client_path_labels(self) -> None:
        cdir = self._current_client_dir()
        if cdir:
            self._lbl_client_path.setText(f"경로: {cdir}")
            self._lbl_client_path.setToolTip(cdir)
        else:
            self._lbl_client_path.setText("경로: 미지정 ([자동탐색] 또는 [폴더 지정]을 눌러주세요)")
            self._lbl_client_path.setToolTip("")

        ver = read_client_version(cdir) if cdir else None
        if ver is not None:
            self._lbl_client_ver.setText(f"현재 V{ver}")
            self._lbl_client_ver.setStyleSheet("color: #38BDF8; font-size: 11px; font-weight: bold;")
        else:
            self._lbl_client_ver.setText("버전 미확인")
            self._lbl_client_ver.setStyleSheet("color: #94A3B8; font-size: 11px;")

        latest = self._latest_versions.get(self._server)
        self._update_patch_version_badge(ver, latest)

        # Tooltips for 1~3 client slots
        slots = self._config.launcher.client_paths.get(self._server, ["", "", ""])
        for i, btn in enumerate(self._slot_btns):
            p = slots[i] if i < len(slots) else ""
            btn.setToolTip(p if p else f"{i + 1}클라 경로 미지정")

    def _update_patch_version_badge(self, current_ver: int | None, latest_ver: int | None) -> None:
        cur_txt = f"V{current_ver}" if current_ver is not None else "-"
        if latest_ver is None:
            self._lbl_patch_ver.setText(f"현재 {cur_txt}  ·  서버 미확인")
            self._lbl_patch_ver.setStyleSheet("color: #CBD5E1; font-size: 11px; font-weight: bold;")
            return
        if current_ver is not None and current_ver >= latest_ver:
            self._lbl_patch_ver.setText(f"현재 {cur_txt}  ·  최신 V{latest_ver} (최신)")
            self._lbl_patch_ver.setStyleSheet("color: #4ADE80; font-size: 11px; font-weight: bold;")
        else:
            self._lbl_patch_ver.setText(f"현재 {cur_txt}  ·  최신 V{latest_ver} (패치 필요)")
            self._lbl_patch_ver.setStyleSheet("color: #FACC15; font-size: 11px; font-weight: bold;")

    def _on_server_selected(self, server_key: str) -> None:
        self._server = server_key
        self._save_config_safe()
        self._refresh_client_path_labels()

    def _on_slot_selected(self, slot_idx: int) -> None:
        self._slot = max(0, min(2, slot_idx))
        self._save_config_safe()
        self._refresh_client_path_labels()

    def _on_auto_detect_path(self) -> None:
        detected = detect_install_path(self._server)
        if not detected:
            _show_dark_message(
                self,
                "경로 탐색 실패",
                f"{SERVERS[self._server].name} 설치 경로를 레지스트리에서 찾지 못했습니다.\n"
                "[폴더 지정] 버튼으로 직접 선택해 주세요.",
                icon=QMessageBox.Icon.Information,
            )
            return
        self._set_current_client_dir(detected)
        self._set_launch_status(f"● 자동 탐색 완료: {detected}", "#4ADE80")

    def _on_browse_client_dir(self) -> None:
        start_dir = self._current_client_dir() or r"C:\AKInteractive"
        chosen = QFileDialog.getExistingDirectory(
            self,
            f"거상 {SERVERS[self._server].name} {self._slot + 1}클라 폴더 선택",
            start_dir,
        )
        if not chosen:
            return
        ok, msg = validate_client_dir(chosen)
        if not ok:
            _show_dark_message(self, "폴더 확인", msg, icon=QMessageBox.Icon.Warning)
            return
        self._set_current_client_dir(chosen)
        self._set_launch_status(f"● {self._slot + 1}클라 폴더가 지정되었습니다.", "#38BDF8")

    # -----------------------------------------------------------------------
    # Account Selection & Management
    # -----------------------------------------------------------------------

    def _reload_account_combo(self) -> None:
        prev_id = self._acc_combo.currentData() or self._config.launcher.last_account_id
        self._acc_combo.blockSignals(True)
        self._acc_combo.clear()
        accounts = self._store.list_accounts()
        if not accounts:
            self._acc_combo.addItem("(저장된 계정 없음 — 계정 관리에서 추가)", "")
        else:
            for acc in accounts:
                lock = "🔒 " if acc.has_password else ""
                self._acc_combo.addItem(f"{lock}{acc.display_label()}", acc.account_id)
        if prev_id:
            idx = self._acc_combo.findData(prev_id)
            if idx >= 0:
                self._acc_combo.setCurrentIndex(idx)
        self._acc_combo.blockSignals(False)

    def _on_account_changed(self, _index: int) -> None:
        aid = str(self._acc_combo.currentData() or "")
        self._config.launcher.last_account_id = aid
        acc = self._store.get_account(aid) if aid else None
        if acc is not None and acc.preferred_server in SERVERS:
            self._server = acc.preferred_server
            self._sync_server_and_slot_ui()
        self._save_config_safe()

    def _open_account_manager(self) -> None:
        dlg = AccountManagerDialog(self._store, self)
        dlg.exec()
        self._reload_account_combo()

    def _set_launch_status(self, text: str, color: str = "#94A3B8") -> None:
        self._lbl_launch_status.setText(text)
        self._lbl_launch_status.setStyleSheet(f"color: {color}; font-size: 11px;")

    # -----------------------------------------------------------------------
    # Login & Game Launch Flow
    # -----------------------------------------------------------------------

    def _selected_account_id(self) -> str:
        return str(self._acc_combo.currentData() or "").strip()

    def _on_login_clicked(self) -> None:
        if not _webengine_enabled() or not self._ensure_webengine():
            _show_dark_message(
                self,
                "웹뷰 사용 불가",
                "PyQt6-WebEngine이 활성화되어 있지 않아 자동 로그인을 진행할 수 없습니다.",
                icon=QMessageBox.Icon.Warning,
            )
            return
        aid = self._selected_account_id()
        if not aid:
            self._open_account_manager()
            aid = self._selected_account_id()
            if not aid:
                return
        self._start_web_flow(action="login", account_id=aid, client_dir="")

    def _on_launch_clicked(self) -> None:
        if not _webengine_enabled() or not self._ensure_webengine():
            _show_dark_message(
                self,
                "웹뷰 사용 불가",
                "PyQt6-WebEngine이 활성화되어 있지 않아 게임 실행을 진행할 수 없습니다.",
                icon=QMessageBox.Icon.Warning,
            )
            return
        cdir = self._current_client_dir()
        ok, msg = validate_client_dir(cdir)
        if not ok:
            _show_dark_message(self, "클라이언트 경로 확인", msg, icon=QMessageBox.Icon.Warning)
            return
        if is_client_dir_running(cdir):
            _show_dark_message(
                self,
                "이미 실행 중",
                f"선택한 {self._slot + 1}클라 폴더에서 이미 거상이 실행 중입니다.\n"
                "다른 클라이언트 슬롯을 선택해 주세요.",
                icon=QMessageBox.Icon.Warning,
            )
            return

        aid = self._selected_account_id()
        if not aid:
            # Allow launching if already manually logged in via WebView
            if self._logged_in_account:
                self._pending_action = "launch"
                self._pending_account_id = self._logged_in_account
                self._pending_client_dir = cdir
                self._trigger_socket_start()
                return
            self._open_account_manager()
            aid = self._selected_account_id()
            if not aid:
                return

        self._start_web_flow(action="launch", account_id=aid, client_dir=cdir)

    def _on_logout_clicked(self) -> None:
        self._cancel_pending_launch()
        self._logged_in_account = ""
        if self._web_view is not None:
            self._set_launch_status("● 로그아웃 중...", "#38BDF8")
            self._navigate_web(GERSANG_LOGOUT_URL)

    def _start_web_flow(self, *, action: str, account_id: str, client_dir: str) -> None:
        self._cancel_pending_launch()
        self._pending_action = action
        self._pending_account_id = account_id
        self._pending_client_dir = client_dir
        self._login_submitted_for_page = False
        self._otp_retry_cooldown = 0
        self._last_otp_error = ""

        if self._logged_in_account and self._logged_in_account == account_id:
            if action == "launch":
                self._set_launch_status(f"● [{account_id}] 세션 확인됨 · 게임 실행 준비 중...", "#38BDF8")
                self._trigger_socket_start()
            else:
                self._set_launch_status(f"✓ 이미 [{account_id}] 계정으로 로그인되어 있습니다.", "#4ADE80")
                self._pending_action = ""
            return

        if self._logged_in_account and self._logged_in_account != account_id:
            self._set_launch_status(f"● 계정 전환을 위해 기존 세션 로그아웃 중...", "#38BDF8")
            self._navigate_web(GERSANG_LOGOUT_URL)
            return

        self._set_launch_status(f"● [{account_id}] 거상 로그인 페이지 이동 중...", "#38BDF8")
        self._navigate_web(GERSANG_LOGIN_URL)

    def _on_web_load_finished(self, ok: bool) -> None:
        if not ok or self._web_view is None or self._web_page is None:
            if self._pending_action:
                self._set_launch_status("✕ 거상 홈페이지 로드에 실패했습니다. 네트워크를 확인해 주세요.", "#F87171")
                self._pending_action = ""
            return

        url_str = self._web_view.url().toString()
        parsed = urllib.parse.urlparse(url_str)
        path = parsed.path.lower()

        if "logoutproc.gs" in path:
            self._logged_in_account = ""
            if self._pending_action:
                self._navigate_web(GERSANG_LOGIN_URL)
            else:
                self._set_launch_status("● 로그아웃 완료", "#94A3B8")
            return

        if "/member/otp.gs" in path:
            if self._pending_action and not self._otp_prompt_active:
                self._prompt_and_submit_otp()
            return

        if "/member/logincertup.gs" in path:
            self._btn_toggle_web.setChecked(True)
            self._set_launch_status(
                "⚠ 휴대폰 본인인증이 필요합니다. 아래 웹뷰에서 직접 인증을 완료해 주세요.",
                "#FACC15",
            )
            return

        if "/member/login.gs" in path:
            if self._pending_action and not self._login_submitted_for_page:
                self._inject_login_credentials()
            return

        # Check whether the loaded Gersang page is authenticated
        if "gersang.co.kr" in (parsed.hostname or "").lower():
            js_check = (
                "(function(){"
                "var out = document.querySelector('a[href*=\"logoutProc.gs\"]');"
                "var info = document.querySelector('a[href*=\"/mypage/information.gs\"]');"
                "return Boolean(out || info);"
                "})();"
            )
            self._web_page.runJavaScript(js_check, self._on_auth_check_result)

    def _on_auth_check_result(self, is_logged_in: Any) -> None:
        if not bool(is_logged_in):
            if self._pending_action:
                self._navigate_web(GERSANG_LOGIN_URL)
            return

        if self._pending_account_id:
            self._logged_in_account = self._pending_account_id

        if self._pending_action == "login":
            self._pending_action = ""
            self._set_launch_status(
                f"✓ [{self._logged_in_account or '계정'}] 로그인 완료!",
                "#4ADE80",
            )
        elif self._pending_action == "launch":
            self._trigger_socket_start()

    def _inject_login_credentials(self) -> None:
        aid = self._pending_account_id
        try:
            pw = self._store.get_password(aid)
        except CredentialError as exc:
            self._pending_action = ""
            self._set_launch_status(f"✕ 저장된 암호 복호화 실패: {exc}", "#F87171")
            return

        if not pw:
            self._btn_toggle_web.setChecked(True)
            self._set_launch_status(
                f"⚠ [{aid}] 저장된 비밀번호가 없습니다. 웹뷰에서 직접 로그인하거나 계정 관리에서 비밀번호를 저장해 주세요.",
                "#FACC15",
            )
            return

        self._login_submitted_for_page = True
        self._set_launch_status(f"● [{aid}] 로그인 시도 중...", "#38BDF8")
        js = (
            "(function(id, pw){"
            "var idEl = document.getElementById('GSuserID');"
            "var pwEl = document.getElementById('GSuserPW');"
            "var btn = document.getElementById('btn_Login');"
            "if (!idEl || !pwEl || !btn) return 'missing';"
            "idEl.value = id; pwEl.value = pw; btn.click(); return 'ok';"
            f"}})({json.dumps(aid)}, {json.dumps(pw)});"
        )
        self._web_page.runJavaScript(js, self._on_login_js_result)

    def _on_login_js_result(self, result: Any) -> None:
        if result != "ok" and self._pending_action:
            self._btn_toggle_web.setChecked(True)
            self._set_launch_status(
                "⚠ 로그인 입력창을 찾지 못했습니다. 아래 웹뷰에서 직접 로그인해 주세요.",
                "#FACC15",
            )

    def _prompt_and_submit_otp(self) -> None:
        self._otp_prompt_active = True
        self._set_launch_status("● OTP 인증번호 입력 대기 중...", "#FACC15")
        try:
            dlg = OtpInputDialog(
                self._pending_account_id or "계정",
                cooldown_sec=self._otp_retry_cooldown,
                error_hint=self._last_otp_error,
                parent=self,
            )
            self._otp_retry_cooldown = 0
            self._last_otp_error = ""
            if dlg.exec() != QDialog.DialogCode.Accepted or not dlg.otp_code:
                self._pending_action = ""
                self._set_launch_status("● OTP 입력이 취소되었습니다.", "#94A3B8")
                return
            otp = dlg.otp_code
            self._set_launch_status("● OTP 인증번호 확인 중...", "#38BDF8")
            js = (
                "(function(code){"
                "var el = document.getElementById('GSotpNo');"
                "var form = document.querySelector('form[action*=\"otpProc.gs\"]') || document.forms[0];"
                "if (!el || !form) return 'missing';"
                "el.value = code; form.submit(); return 'ok';"
                f"}})({json.dumps(otp)});"
            )
            self._web_page.runJavaScript(js)
        finally:
            self._otp_prompt_active = False

    def _on_web_js_alert(self, msg: str) -> None:
        clean = msg.strip()
        if not clean:
            return
        if "인증번호가 다릅니다" in clean or "잘못된 암호" in clean:
            self._otp_retry_cooldown = 5
            self._last_otp_error = f"{clean} (거상 정책상 5초 후 재입력 가능)"
            self._set_launch_status(f"⚠ {clean}", "#FACC15")
            return
        if "5초 후에 재로그인" in clean:
            self._set_launch_status(f"⚠ {clean} — 5초 후 다시 시도해 주세요.", "#FACC15")
            self._pending_action = ""
            return
        if "아이디" in clean and "비밀번호" in clean:
            self._set_launch_status(f"✕ {clean}", "#F87171")
            self._pending_action = ""
            return
        if ("IP" in clean and "차단" in clean) or ("연속" in clean and "5회" in clean):
            self._btn_toggle_web.setChecked(True)
            self._set_launch_status(f"✕ {clean}", "#F87171")
            self._pending_action = ""
            return
        self._set_launch_status(f"● 홈페이지 알림: {clean}", "#FACC15")

    def _trigger_socket_start(self) -> None:
        if self._launch_worker is not None and self._launch_worker.isRunning():
            return

        self._set_launch_status(
            f"● 로컬 실행 브리지(127.0.0.1:{DEFAULT_LAUNCH_PORT}) 준비 중...",
            "#38BDF8",
        )
        self._btn_launch.setEnabled(False)

        worker = _LaunchSocketWorker(parent=self)
        worker.socket_ready.connect(self._on_launch_socket_ready)
        worker.payload_received.connect(self._on_launch_payload_received)
        worker.cancelled.connect(self._on_launch_cancelled)
        worker.failed.connect(self._on_launch_failed)
        worker.finished.connect(self._on_launch_worker_finished)
        self._launch_worker = worker
        worker.start()

    def _on_launch_socket_ready(self, _port: int) -> None:
        if self._web_page is None:
            return
        srv_param = SERVERS[self._server].web_param
        self._set_launch_status(
            f"● [{SERVERS[self._server].name}] 실행 토큰 요청 중...",
            "#38BDF8",
        )
        js = (
            "(function(srv){"
            "if (typeof socketStart === 'function') {"
            "  socketStart(srv);"
            "} else {"
            "  setTimeout(function(){"
            "    if (typeof socketStart === 'function') socketStart(srv);"
            "  }, 1500);"
            "}"
            f"}})({json.dumps(srv_param)});"
        )
        self._web_page.runJavaScript(js)

    def _on_launch_payload_received(self, payload: GameStartPayload) -> None:
        cdir = self._pending_client_dir or self._current_client_dir()
        self._pending_action = ""
        try:
            launch_run_exe(cdir, payload, elevate=True)
        except LaunchError as exc:
            self._set_launch_status(f"✕ 게임 실행 실패: {exc}", "#F87171")
            _show_dark_message(self, "게임 실행 실패", str(exc), icon=QMessageBox.Icon.Critical)
            return
        if self._config.launcher.auto_release_webview_after_launch:
            self._set_launch_status(
                f"✓ [{SERVERS[self._server].name} · {self._slot + 1}클라] Run.exe 실행 완료! (8초 후 웹뷰 자동 해제)",
                "#4ADE80",
            )
            self._web_release_timer.start(8000)
        else:
            self._set_launch_status(
                f"✓ [{SERVERS[self._server].name} · {self._slot + 1}클라] Run.exe 실행 완료!",
                "#4ADE80",
            )

    def _on_launch_cancelled(self, msg: str) -> None:
        self._pending_action = ""
        self._set_launch_status(f"● {msg}", "#94A3B8")

    def _on_launch_failed(self, err: str) -> None:
        self._pending_action = ""
        self._set_launch_status(f"✕ {err}", "#F87171")

    def _on_launch_worker_finished(self) -> None:
        self._btn_launch.setEnabled(True)
        self._launch_worker = None

    def _cancel_pending_launch(self) -> None:
        self._pending_action = ""
        if self._launch_worker is not None and self._launch_worker.isRunning():
            self._launch_worker.request_cancel()

    # -----------------------------------------------------------------------
    # Official Client Patcher UI Handlers
    # -----------------------------------------------------------------------

    def _on_patch_opts_changed(self) -> None:
        self._config.launcher.patch_all_clients = self._chk_patch_all.isChecked()
        self._config.launcher.delete_patch_temp = self._chk_delete_temp.isChecked()
        self._save_config_safe()

    def _collect_patch_target_dirs(self) -> list[str]:
        if not self._chk_patch_all.isChecked():
            cdir = self._current_client_dir()
            return [cdir] if cdir else []
        slots = self._config.launcher.client_paths.get(self._server, ["", "", ""])
        targets: list[str] = []
        # Put active slot first, then any other valid configured slots
        ordered = [self._current_client_dir()] + [p for p in slots if p]
        for p in ordered:
            clean = p.strip()
            if not clean:
                continue
            ok, _ = validate_client_dir(clean)
            if ok and clean not in targets:
                targets.append(clean)
        return targets

    def _on_check_version(self) -> None:
        if self._ver_worker is not None and self._ver_worker.isRunning():
            return
        self._btn_check_ver.setEnabled(False)
        self._lbl_patch_status.setText(f"{SERVERS[self._server].name} 최신 패치 버전 조회 중...")
        worker = _VersionCheckWorker(self._server, parent=self)
        worker.finished_ok.connect(self._on_version_check_ok)
        worker.failed.connect(self._on_version_check_failed)
        worker.finished.connect(self._on_version_check_done)
        self._ver_worker = worker
        worker.start()

    def _on_version_check_ok(self, server: str, latest: int, notes: list[PatchNoteEntry]) -> None:
        self._latest_versions[server] = latest
        self._patch_notes[server] = notes
        if server == self._server:
            cur = read_client_version(self._current_client_dir())
            self._update_patch_version_badge(cur, latest)
            if cur is not None and cur >= latest:
                self._lbl_patch_status.setText(f"✓ 최신 버전입니다 (V{cur}).")
            elif cur is not None:
                self._lbl_patch_status.setText(
                    f"업데이트 가능: V{cur} → V{latest} ([⬇ 패치 시작]을 눌러 적용하세요)"
                )
            else:
                self._lbl_patch_status.setText(f"서버 최신 버전: V{latest} (클라이언트 폴더를 먼저 지정해 주세요)")

    def _on_version_check_failed(self, server: str, err: str) -> None:
        if server == self._server:
            self._lbl_patch_status.setText(f"✕ 버전 확인 실패: {err}")

    def _on_version_check_done(self) -> None:
        self._btn_check_ver.setEnabled(True)
        self._ver_worker = None

    def _on_open_patch_notes(self) -> None:
        notes = self._patch_notes.get(self._server)
        if notes is None:
            # Fetch synchronously only if not yet cached, or trigger background check
            self._on_check_version()
            _show_dark_message(
                self,
                "패치노트 조회 중",
                "서버에서 최신 패치노트를 불러오는 중입니다. 잠시 후 다시 [패치노트]를 눌러주세요.",
                icon=QMessageBox.Icon.Information,
            )
            return
        dlg = PatchNotesDialog(SERVERS[self._server].name, notes, parent=self)
        dlg.exec()

    def _on_start_patch(self) -> None:
        if self._patch_worker is not None and self._patch_worker.isRunning():
            return
        targets = self._collect_patch_target_dirs()
        if not targets:
            _show_dark_message(
                self,
                "패치 대상 없음",
                "패치할 클라이언트 폴더가 지정되지 않았거나 올바르지 않습니다.\n"
                "[자동탐색] 또는 [폴더 지정]으로 거상 폴더를 설정해 주세요.",
                icon=QMessageBox.Icon.Warning,
            )
            return

        self._btn_start_patch.setEnabled(False)
        self._btn_check_ver.setEnabled(False)
        self._btn_cancel_patch.setEnabled(True)
        self._patch_progress.setValue(0)
        self._lbl_patch_status.setText(f"패치 준비 중... (대상 {len(targets)}개 폴더)")

        worker = _PatchWorker(
            self._server,
            targets,
            latest_version=self._latest_versions.get(self._server),
            delete_temp=self._chk_delete_temp.isChecked(),
            parent=self,
        )
        worker.progress_updated.connect(self._on_patch_progress)
        worker.finished_ok.connect(self._on_patch_finished_ok)
        worker.cancelled.connect(self._on_patch_cancelled)
        worker.failed.connect(self._on_patch_failed)
        worker.finished.connect(self._on_patch_worker_done)
        self._patch_worker = worker
        worker.start()

    def _on_cancel_patch(self) -> None:
        if self._patch_worker is not None and self._patch_worker.isRunning():
            self._patch_worker.request_cancel()
            self._btn_cancel_patch.setEnabled(False)
            self._lbl_patch_status.setText("패치 중단 요청됨... 현재 작업 정리 중")

    def _on_patch_progress(self, progress: PatchProgress) -> None:
        self._patch_progress.setValue(max(0, min(100, int(round(progress.overall_percent)))))
        self._lbl_patch_status.setText(progress.message)

    def _on_patch_finished_ok(self, result: PatchResult) -> None:
        self._latest_versions[result.server] = result.latest_version
        self._patch_progress.setValue(100)
        self._refresh_client_path_labels()
        if result.already_up_to_date:
            self._lbl_patch_status.setText(f"✓ 이미 최신 버전입니다 (V{result.latest_version}).")
        else:
            self._lbl_patch_status.setText(
                f"✓ 패치 완료! V{result.previous_version} → V{result.latest_version} "
                f"({result.applied_files}개 파일 · {len(result.target_dirs)}개 클라 적용)"
            )

    def _on_patch_cancelled(self, msg: str) -> None:
        self._lbl_patch_status.setText(f"● {msg} (다시 시작하면 이어서 패치됩니다)")
        self._refresh_client_path_labels()

    def _on_patch_failed(self, err: str) -> None:
        self._lbl_patch_status.setText(f"✕ 패치 오류: {err}")
        _show_dark_message(self, "패치 실패", err, icon=QMessageBox.Icon.Critical)

    def _on_patch_worker_done(self) -> None:
        self._btn_start_patch.setEnabled(True)
        self._btn_check_ver.setEnabled(True)
        self._btn_cancel_patch.setEnabled(False)
        self._patch_worker = None

    # -----------------------------------------------------------------------
    # Game Window Position Controls
    # -----------------------------------------------------------------------

    def refresh_window_pos_ui(self) -> None:
        self._chk_remember_win_pos.blockSignals(True)
        self._chk_remember_win_pos.setChecked(self._config.launcher.remember_game_window_pos)
        self._chk_remember_win_pos.blockSignals(False)
        if self._window_pos_mgr is not None:
            self._lbl_win_pos_summary.setText(self._window_pos_mgr.summary_text())
        else:
            saved = self._config.launcher.saved_window_positions
            self._lbl_win_pos_summary.setText(
                f"저장된 창 위치 {len(saved)}개" if saved else "저장된 창 위치 없음"
            )

    def _on_remember_win_pos_toggled(self, checked: bool) -> None:
        self._config.launcher.remember_game_window_pos = checked
        if self._window_pos_mgr is not None:
            self._window_pos_mgr.set_enabled(checked)
        self._save_config_safe()
        self.refresh_window_pos_ui()

    def _on_save_win_pos_now(self) -> None:
        if self._window_pos_mgr is None:
            return
        saved = self._window_pos_mgr.save_current_positions()
        self.refresh_window_pos_ui()
        if not saved:
            self._set_launch_status(
                "● 실행 중인 거상 창모드 창을 찾지 못했습니다 (최소화·전체화면 제외).",
                "#FACC15",
            )
            return
        coords = ", ".join(f"({x}, {y})" for _k, x, y in saved)
        self._set_launch_status(f"✓ 거상 창 위치 저장 완료: {coords}", "#4ADE80")

    def _on_restore_win_pos_now(self) -> None:
        if self._window_pos_mgr is None:
            return
        restored = self._window_pos_mgr.restore_now()
        if not restored:
            self._set_launch_status(
                "● 복원할 거상 창이 없거나 저장된 위치가 아직 없습니다.",
                "#FACC15",
            )
            return
        coords = ", ".join(f"({x}, {y})" for _k, x, y in restored)
        self._set_launch_status(f"✓ 거상 창을 저장된 위치로 이동했습니다: {coords}", "#4ADE80")

    # -----------------------------------------------------------------------
    # Clean Shutdown
    # -----------------------------------------------------------------------

    def shutdown(self) -> None:
        """Stop all background threads and release local sockets & WebEngine cleanly on app exit."""
        self._cancel_pending_launch()
        self.release_webengine()
        if self._patch_worker is not None and self._patch_worker.isRunning():
            self._patch_worker.request_cancel()
            self._patch_worker.wait(2000)
        if self._launch_worker is not None and self._launch_worker.isRunning():
            self._launch_worker.request_cancel()
            self._launch_worker.wait(1500)
        if self._ver_worker is not None and self._ver_worker.isRunning():
            self._ver_worker.wait(1000)
