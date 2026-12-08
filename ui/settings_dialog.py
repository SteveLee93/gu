"""Streamlined, high-contrast dark Settings dialog with Mini HUD & Pinned Mercenary controls."""

from __future__ import annotations

from copy import deepcopy
from typing import Callable, Sequence

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSlider,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.capture import CaptureError, list_interfaces
from core.config import AppConfig, DEFAULT_MINI_HUD_FIELDS, MINI_HUD_FIELD_OPTIONS
from core.process_detector import suggest_target_endpoint
from ui.styles import DARK_DIALOG_STYLESHEET


class SettingsDialog(QDialog):
    """High-contrast tabbed settings dialog for hunting automation, Mini HUD, and pinned unit."""

    def __init__(
        self,
        config: AppConfig,
        *,
        available_units: Sequence[str] = (),
        on_export_data: Callable[[], None] | None = None,
        on_import_data: Callable[[], AppConfig | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._config = deepcopy(config)
        self._available_units = list(available_units)
        self._on_export_data = on_export_data
        self._on_import_data = on_import_data

        self.setWindowTitle("Gersang Utility - 설정")
        self.setMinimumWidth(540)
        self.setStyleSheet(DARK_DIALOG_STYLESHEET)
        self._build_ui()
        self._load_values()
        self._refresh_interfaces()

    @property
    def updated_config(self) -> AppConfig:
        return self._config

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(10)
        root.setContentsMargins(12, 12, 12, 12)

        tabs = QTabWidget()
        tabs.addTab(self._build_mini_and_display_tab(), "미니 HUD · 추적 용병 · 화면")
        tabs.addTab(self._build_hunting_and_conn_tab(), "사냥 자동화 · 거상 연결")
        root.addWidget(tabs, 1)

        # Backup / Restore (Export / Import) quick bar
        backup_group = QGroupBox("저장 데이터 백업 · 복원 (내보내기 / 가져오기)")
        backup_vbox = QVBoxLayout(backup_group)
        backup_vbox.setContentsMargins(10, 8, 10, 8)
        backup_vbox.setSpacing(5)

        backup_row = QHBoxLayout()
        backup_row.setSpacing(8)
        self.btn_export_data = QPushButton("📤 데이터 내보내기 (.zip)")
        self.btn_export_data.setToolTip(
            "환경 설정 · 사냥 기록 · 시세 · 아이템 단가 · 사통팔달 키워드 · 맵/몬스터 사전을 ZIP으로 백업합니다"
        )
        self.btn_export_data.clicked.connect(self._handle_export_data)

        self.btn_import_data = QPushButton("📥 데이터 가져오기 (.zip)")
        self.btn_import_data.setToolTip(
            "백업 ZIP 파일에서 데이터를 병합하거나 덮어쓰기로 복원합니다"
        )
        self.btn_import_data.clicked.connect(self._handle_import_data)

        backup_row.addWidget(self.btn_export_data, 1)
        backup_row.addWidget(self.btn_import_data, 1)
        backup_vbox.addLayout(backup_row)

        backup_hint = QLabel(
            "※ 설정·사냥 기록·시세·아이템 단가·사통팔달·사전이 포함됩니다. "
            "(보안상 DPAPI 계정 비밀번호·웹뷰 세션은 제외)"
        )
        backup_hint.setObjectName("HintLabel")
        backup_hint.setWordWrap(True)
        backup_vbox.addWidget(backup_hint)
        root.addWidget(backup_group)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("저장 및 적용")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("취소")
        buttons.accepted.connect(self._on_save)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _build_mini_and_display_tab(self) -> QWidget:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(8, 10, 8, 8)
        vbox.setSpacing(10)

        # 1) Pinned / Focused Mercenary Group
        pin_group = QGroupBox("★ 집중 추적 용병 (누적 경험치 고정 표시)")
        pin_form = QFormLayout(pin_group)
        pin_form.setSpacing(8)

        pin_row = QHBoxLayout()
        self.pinned_unit_combo = QComboBox()
        self.pinned_unit_combo.setEditable(True)
        self.pinned_unit_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        if self.pinned_unit_combo.lineEdit() is not None:
            self.pinned_unit_combo.lineEdit().setPlaceholderText(
                "예: 증장천왕 (비워두면 가장 EXP 높은 용병 자동 표시)"
            )
        self.pinned_unit_combo.addItem("")
        seen_names: set[str] = set()
        for nm in self._available_units:
            cleaned = nm.strip()
            if cleaned and cleaned not in seen_names:
                self.pinned_unit_combo.addItem(cleaned)
                seen_names.add(cleaned)

        btn_clear_pin = QPushButton("해제")
        btn_clear_pin.clicked.connect(lambda: self.pinned_unit_combo.setCurrentText(""))
        pin_row.addWidget(self.pinned_unit_combo, 1)
        pin_row.addWidget(btn_clear_pin)
        pin_form.addRow("추적할 용병 이름:", pin_row)

        pin_hint = QLabel(
            "지정한 용병(예: 증장천왕)의 누적 EXP·시간당 EXP를 미니 HUD와 사냥 화면 상단에 강조 표시합니다.\n"
            "사냥 탭의 용병 목록에서 원하는 용병을 더블클릭해도 즉시 지정할 수 있습니다."
        )
        pin_hint.setObjectName("HintLabel")
        pin_hint.setWordWrap(True)
        pin_form.addRow("", pin_hint)
        vbox.addWidget(pin_group)

        # 2) Mini HUD Fields Selection Group
        mini_group = QGroupBox("미니 HUD 표시 항목 설정 (단축키: F8)")
        mini_vbox = QVBoxLayout(mini_group)
        mini_vbox.setSpacing(8)

        preset_row = QHBoxLayout()
        preset_lbl = QLabel("미니 바에 표시할 정보 칩을 선택하세요:")
        preset_lbl.setObjectName("HintLabel")
        btn_preset_default = QPushButton("추천 기본값")
        btn_preset_default.clicked.connect(self._apply_default_mini_fields)
        btn_preset_exp = QPushButton("경험치 집중")
        btn_preset_exp.clicked.connect(
            lambda: self._set_mini_fields(["elapsed", "pinned_unit", "exp_per_hour", "satiety"])
        )
        btn_preset_profit = QPushButton("수익 집중")
        btn_preset_profit.clicked.connect(
            lambda: self._set_mini_fields(["elapsed", "total_revenue", "revenue_per_hour", "satiety"])
        )
        preset_row.addWidget(preset_lbl, 1)
        preset_row.addWidget(btn_preset_default)
        preset_row.addWidget(btn_preset_exp)
        preset_row.addWidget(btn_preset_profit)
        mini_vbox.addLayout(preset_row)

        mini_grid = QGridLayout()
        mini_grid.setSpacing(7)
        self.mini_field_checks: dict[str, QCheckBox] = {}
        for idx, (key, label) in enumerate(MINI_HUD_FIELD_OPTIONS):
            chk = QCheckBox(label)
            self.mini_field_checks[key] = chk
            mini_grid.addWidget(chk, idx // 2, idx % 2)
        mini_vbox.addLayout(mini_grid)
        vbox.addWidget(mini_group)

        # 3) Overlay & Window Integration Group
        ov_group = QGroupBox("오버레이 화면 및 창 연동")
        ov_form = QFormLayout(ov_group)
        ov_form.setSpacing(8)

        opacity_row = QHBoxLayout()
        self.opacity_slider = QSlider(Qt.Orientation.Horizontal)
        self.opacity_slider.setRange(35, 100)
        self.opacity_label = QLabel("90%")
        self.opacity_label.setMinimumWidth(42)
        self.opacity_slider.valueChanged.connect(
            lambda val: self.opacity_label.setText(f"{val}%")
        )
        opacity_row.addWidget(self.opacity_slider, 1)
        opacity_row.addWidget(self.opacity_label)
        ov_form.addRow("불투명도:", opacity_row)

        self.chk_auto_hide = QCheckBox("거상 창 활성화 시에만 오버레이 표시 (다른 창 전환 시 자동 숨김)")
        ov_form.addRow("거상 창 연동:", self.chk_auto_hide)

        self.chk_mouse_clip = QCheckBox("전투 진입 시 게임 창 안에 마우스 자동 가두기 (종료 시 자동 해제)")
        ov_form.addRow("마우스 가두기:", self.chk_mouse_clip)

        self.chk_remember_win_pos = QCheckBox("거상 창모드 위치 자동 기억 · 실행 시 기존 위치로 자동 이동")
        ov_form.addRow("게임 창 위치:", self.chk_remember_win_pos)

        hotkey_hint = QLabel(
            "전역 단축키: F8 미니 HUD · F9 숨기기/보이기 · F10 클릭 투과 · F11 마우스 가두기 해제"
        )
        hotkey_hint.setObjectName("HintLabel")
        ov_form.addRow("", hotkey_hint)
        vbox.addWidget(ov_group)

        vbox.addStretch(1)
        return tab

    def _build_hunting_and_conn_tab(self) -> QWidget:
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        vbox.setContentsMargins(8, 10, 8, 8)
        vbox.setSpacing(10)

        # 1) Hunting Automation & Pricing Group
        auto_group = QGroupBox("사냥 자동화 · 알림 · 상재 보너스")
        auto_form = QFormLayout(auto_group)
        auto_form.setSpacing(8)

        self.chk_auto_start = QCheckBox("전투 진입 감지 시 사냥 측정 자동 시작")
        auto_form.addRow("사냥 자동 시작:", self.chk_auto_start)

        afk_row = QHBoxLayout()
        self.spin_afk_min = QSpinBox()
        self.spin_afk_min.setRange(0, 60)
        self.spin_afk_min.setSuffix(" 분")
        self.spin_afk_min.setSpecialValueText("사용 안 함 (0분)")
        afk_hint = QLabel("무전투 시 자동 일시정지 (재전투 시 자동 재개)")
        afk_hint.setObjectName("HintLabel")
        afk_row.addWidget(self.spin_afk_min)
        afk_row.addWidget(afk_hint, 1)
        auto_form.addRow("자리비움 정지:", afk_row)

        sat_row = QHBoxLayout()
        self.spin_satiety = QSpinBox()
        self.spin_satiety.setRange(0, 10000)
        self.spin_satiety.setSingleStep(50)
        self.spin_satiety.setSpecialValueText("경고 끄기 (0)")
        sat_hint = QLabel("이하로 떨어지면 소리 + 팝업 경고")
        sat_hint.setObjectName("HintLabel")
        sat_row.addWidget(self.spin_satiety)
        sat_row.addWidget(sat_hint, 1)
        auto_form.addRow("포만감 경고:", sat_row)

        bonus_row = QHBoxLayout()
        self.spin_shop_bonus = QSpinBox()
        self.spin_shop_bonus.setRange(0, 50)
        self.spin_shop_bonus.setSuffix(" %")
        bonus_hint = QLabel("마을 기본 상재가에 적용할 상재 스킬 보너스 (기본 30%)")
        bonus_hint.setObjectName("HintLabel")
        bonus_row.addWidget(self.spin_shop_bonus)
        bonus_row.addWidget(bonus_hint, 1)
        auto_form.addRow("상재 보너스:", bonus_row)

        vbox.addWidget(auto_group)

        # 1.5) Field Attackable Monster Click-Through Overlay Calibration Group
        fo_group = QGroupBox("🎯 필드 전투 가능 몬스터 투과 표시 (클릭 통과)")
        fo_form = QFormLayout(fo_group)
        fo_form.setSpacing(6)

        self.chk_field_overlay = QCheckBox("전투 가능한 몬스터만 게임 창 위에 투과 링으로 표시")
        fo_form.addRow("투과 표시:", self.chk_field_overlay)

        self.chk_field_only_last_hunted = QCheckBox("내가 직전에 사냥한 몬스터 종류만 표시")
        fo_form.addRow("대상 필터:", self.chk_field_only_last_hunted)

        reveal_row = QHBoxLayout()
        self.chk_field_battle_reveal = QCheckBox("전투 진입 후")
        self.spin_field_battle_reveal_sec = QSpinBox()
        self.spin_field_battle_reveal_sec.setRange(0, 60)
        self.spin_field_battle_reveal_sec.setSuffix(" 초 뒤 미리 표시")
        self.chk_field_battle_reveal.toggled.connect(self.spin_field_battle_reveal_sec.setEnabled)
        reveal_row.addWidget(self.chk_field_battle_reveal)
        reveal_row.addWidget(self.spin_field_battle_reveal_sec)
        reveal_row.addStretch(1)
        fo_form.addRow("전투 중 표시:", reveal_row)

        self.chk_field_show_busy = QCheckBox("다른 유저와 전투 중인 몬스터도 흐린 ✕ 로 함께 표시")
        fo_form.addRow("전투중 표시:", self.chk_field_show_busy)

        tile_row = QHBoxLayout()
        self.spin_field_tile_w = QSpinBox()
        self.spin_field_tile_w.setRange(16, 160)
        self.spin_field_tile_w.setSuffix(" px")
        self.spin_field_tile_h = QSpinBox()
        self.spin_field_tile_h.setRange(8, 96)
        self.spin_field_tile_h.setSuffix(" px")
        btn_fo_reset = QPushButton("기본값")
        btn_fo_reset.clicked.connect(self._reset_field_overlay_calibration)
        tile_row.addWidget(QLabel("가로:"))
        tile_row.addWidget(self.spin_field_tile_w)
        tile_row.addWidget(QLabel("세로:"))
        tile_row.addWidget(self.spin_field_tile_h)
        tile_row.addWidget(btn_fo_reset)
        tile_row.addStretch(1)
        fo_form.addRow("타일 크기:", tile_row)

        off_row = QHBoxLayout()
        self.spin_field_off_x = QSpinBox()
        self.spin_field_off_x.setRange(-400, 400)
        self.spin_field_off_x.setSuffix(" px")
        self.spin_field_off_y = QSpinBox()
        self.spin_field_off_y.setRange(-400, 400)
        self.spin_field_off_y.setSuffix(" px")
        off_row.addWidget(QLabel("X:"))
        off_row.addWidget(self.spin_field_off_x)
        off_row.addWidget(QLabel("Y:"))
        off_row.addWidget(self.spin_field_off_y)
        off_row.addStretch(1)
        fo_form.addRow("중심 보정:", off_row)

        self.combo_field_axis = QComboBox()
        self.combo_field_axis.addItem("표준 아이소메트릭 (기본)", "iso_std")
        self.combo_field_axis.addItem("좌우 반전 아이소메트릭", "iso_flip_x")
        self.combo_field_axis.addItem("직교 (X, Y)", "ortho")
        fo_form.addRow("좌표축 방향:", self.combo_field_axis)

        vbox.addWidget(fo_group)

        # 2) Game Connection & Path Group
        game_group = QGroupBox("거상 자동 연결 및 게임 경로")
        game_form = QFormLayout(game_group)
        game_form.setSpacing(8)

        auto_info = QLabel("실행 중인 거상(Gersang.exe) 서버 IP를 내부에서 자동으로 감지합니다.")
        auto_info.setObjectName("HintLabel")
        game_form.addRow("", auto_info)

        proc_row = QHBoxLayout()
        self.proc_edit = QLineEdit()
        self.proc_edit.setPlaceholderText("기본값: Gersang.exe")
        btn_test_detect = QPushButton("지금 감지 확인")
        btn_test_detect.clicked.connect(self._test_auto_detect)
        proc_row.addWidget(self.proc_edit, 1)
        proc_row.addWidget(btn_test_detect)
        game_form.addRow("대상 프로세스:", proc_row)

        iface_row = QHBoxLayout()
        self.iface_combo = QComboBox()
        btn_refresh_iface = QPushButton("새로고침")
        btn_refresh_iface.clicked.connect(self._refresh_interfaces)
        iface_row.addWidget(self.iface_combo, 1)
        iface_row.addWidget(btn_refresh_iface)
        game_form.addRow("네트워크 어댑터:", iface_row)

        dir_row = QHBoxLayout()
        self.game_dir_edit = QLineEdit()
        self.game_dir_edit.setPlaceholderText(r"예: C:\AKInteractive\Test\AKInteractive\GerTest")
        btn_browse_dir = QPushButton("폴더 선택...")
        btn_browse_dir.clicked.connect(self._browse_game_dir)
        dir_row.addWidget(self.game_dir_edit, 1)
        dir_row.addWidget(btn_browse_dir)
        game_form.addRow("거상 설치 경로:", dir_row)

        self.ip_edit = QLineEdit()
        self.ip_edit.setPlaceholderText("비워두면 거상 실행 시 자동 감지 (수동 지정 시에만 입력)")
        game_form.addRow("서버 IP (선택):", self.ip_edit)

        self.chk_auto_reconnect = QCheckBox("채널/서버 이동 또는 재접속 시 서버 IP 자동 재감지·재연결")
        game_form.addRow("자동 재연결:", self.chk_auto_reconnect)

        vbox.addWidget(game_group)
        vbox.addStretch(1)
        return tab

    def _set_mini_fields(self, keys: Sequence[str]) -> None:
        key_set = set(keys)
        for k, chk in self.mini_field_checks.items():
            chk.setChecked(k in key_set)

    def _apply_default_mini_fields(self) -> None:
        self._set_mini_fields(DEFAULT_MINI_HUD_FIELDS)

    def _reset_field_overlay_calibration(self) -> None:
        self.spin_field_tile_w.setValue(64)
        self.spin_field_tile_h.setValue(32)
        self.spin_field_off_x.setValue(0)
        self.spin_field_off_y.setValue(-24)
        self.combo_field_axis.setCurrentIndex(0)

    def _load_values(self) -> None:
        self.proc_edit.setText(self._config.capture.target_process or "Gersang.exe")
        self.ip_edit.setText(self._config.capture.target_ip)
        self.game_dir_edit.setText(self._config.game_dir)

        ov = self._config.overlay
        self.pinned_unit_combo.setCurrentText(ov.pinned_unit_name or "")
        self.chk_auto_reconnect.setChecked(ov.auto_reconnect_enabled)
        self.chk_auto_start.setChecked(ov.auto_start_hunting)
        self.spin_afk_min.setValue(max(0, ov.afk_pause_minutes))
        self.spin_satiety.setValue(max(0, ov.satiety_alert_threshold))
        self.spin_shop_bonus.setValue(max(0, min(50, ov.shop_bonus_pct)))
        self.chk_auto_hide.setChecked(ov.auto_hide_when_unfocused)
        self.chk_mouse_clip.setChecked(ov.auto_mouse_clip_in_battle)
        self.chk_remember_win_pos.setChecked(self._config.launcher.remember_game_window_pos)
        self.chk_field_overlay.setChecked(ov.field_monster_overlay_enabled)
        self.chk_field_only_last_hunted.setChecked(ov.field_overlay_only_last_hunted)
        self.chk_field_battle_reveal.setChecked(ov.field_overlay_battle_reveal_enabled)
        self.spin_field_battle_reveal_sec.setValue(ov.field_overlay_battle_reveal_sec)
        self.spin_field_battle_reveal_sec.setEnabled(ov.field_overlay_battle_reveal_enabled)
        self.chk_field_show_busy.setChecked(ov.field_overlay_show_in_battle)
        self.spin_field_tile_w.setValue(ov.field_overlay_tile_w)
        self.spin_field_tile_h.setValue(ov.field_overlay_tile_h)
        self.spin_field_off_x.setValue(ov.field_overlay_offset_x)
        self.spin_field_off_y.setValue(ov.field_overlay_offset_y)
        axis_idx = self.combo_field_axis.findData(ov.field_overlay_axis_mode)
        self.combo_field_axis.setCurrentIndex(axis_idx if axis_idx >= 0 else 0)

        pct = max(35, min(100, int(round(ov.opacity * 100))))
        self.opacity_slider.setValue(pct)
        self.opacity_label.setText(f"{pct}%")

        selected_fields = set(ov.mini_hud_fields)
        for key, chk in self.mini_field_checks.items():
            chk.setChecked(key in selected_fields)

    def _refresh_interfaces(self) -> None:
        current_name = self.iface_combo.currentData() or self._config.capture.interface
        self.iface_combo.clear()
        self.iface_combo.addItem("(자동 선택 - 기본 권장)", "")

        try:
            ifaces = list_interfaces()
        except CaptureError as exc:
            self.iface_combo.addItem(f"[탐지 실패: {exc}]", "")
            return
        except Exception as exc:
            self.iface_combo.addItem(f"[어댑터 조회 오류: {exc}]", "")
            return

        selected_idx = 0
        for iface in ifaces:
            self.iface_combo.addItem(iface.display_label(), iface.name)
            if current_name and iface.name == current_name:
                selected_idx = self.iface_combo.count() - 1
        self.iface_combo.setCurrentIndex(selected_idx)

    def _test_auto_detect(self) -> None:
        proc = self.proc_edit.text().strip() or "Gersang"
        conn = suggest_target_endpoint(proc)
        if conn is None:
            QMessageBox.information(
                self,
                "감지 결과",
                f"현재 실행 중인 '{proc}'의 서버 연결을 찾지 못했습니다.\n"
                "거상에 접속한 상태에서 다시 시도해 주세요.",
            )
            return
        self.ip_edit.setText(conn.remote_ip)
        QMessageBox.information(
            self,
            "자동 감지 성공",
            f"감지된 프로세스: {conn.process_name} (PID {conn.pid})\n"
            f"거상 서버 IP: {conn.remote_ip} (포트 전체 자동 수집)",
        )

    def _browse_game_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(
            self,
            "거상 설치 폴더 선택",
            self.game_dir_edit.text(),
        )
        if path:
            self.game_dir_edit.setText(path)

    def _handle_export_data(self) -> None:
        if self._on_export_data is not None:
            self._on_export_data()

    def _handle_import_data(self) -> None:
        if self._on_import_data is None:
            return
        reloaded = self._on_import_data()
        if reloaded is not None:
            self._config = deepcopy(reloaded)
            self._load_values()

    def _on_save(self) -> None:
        ip_text = self.ip_edit.text().strip()
        if ip_text:
            import ipaddress

            try:
                ipaddress.ip_address(ip_text)
            except ValueError:
                QMessageBox.warning(self, "IP 형식 오류", f"유효한 IP 주소가 아닙니다: {ip_text}")
                return

        cap = self._config.capture
        cap.interface = str(self.iface_combo.currentData() or "")
        cap.target_process = self.proc_edit.text().strip() or "Gersang.exe"
        cap.target_ip = ip_text
        cap.target_port = None
        cap.protocol = "tcp"
        cap.parser = "gersang"
        cap.bpf_filter = ""

        self._config.reassembler.mode = "length"
        self._config.game_dir = self.game_dir_edit.text().strip() or self._config.game_dir

        ov = self._config.overlay
        ov.opacity = self.opacity_slider.value() / 100.0
        ov.pinned_unit_name = self.pinned_unit_combo.currentText().strip()
        ov.auto_reconnect_enabled = self.chk_auto_reconnect.isChecked()
        ov.auto_start_hunting = self.chk_auto_start.isChecked()
        ov.afk_pause_minutes = self.spin_afk_min.value()
        ov.satiety_alert_threshold = self.spin_satiety.value()
        ov.shop_bonus_pct = self.spin_shop_bonus.value()
        ov.auto_hide_when_unfocused = self.chk_auto_hide.isChecked()
        ov.auto_mouse_clip_in_battle = self.chk_mouse_clip.isChecked()
        ov.field_monster_overlay_enabled = self.chk_field_overlay.isChecked()
        ov.field_overlay_only_last_hunted = self.chk_field_only_last_hunted.isChecked()
        ov.field_overlay_battle_reveal_enabled = self.chk_field_battle_reveal.isChecked()
        ov.field_overlay_battle_reveal_sec = self.spin_field_battle_reveal_sec.value()
        ov.field_overlay_show_in_battle = self.chk_field_show_busy.isChecked()
        ov.field_overlay_tile_w = self.spin_field_tile_w.value()
        ov.field_overlay_tile_h = self.spin_field_tile_h.value()
        ov.field_overlay_offset_x = self.spin_field_off_x.value()
        ov.field_overlay_offset_y = self.spin_field_off_y.value()
        ov.field_overlay_axis_mode = str(self.combo_field_axis.currentData() or "iso_std")
        self._config.launcher.remember_game_window_pos = self.chk_remember_win_pos.isChecked()
        chosen_mini = [k for k, _ in MINI_HUD_FIELD_OPTIONS if self.mini_field_checks[k].isChecked()]
        ov.mini_hud_fields = chosen_mini or list(DEFAULT_MINI_HUD_FIELDS)
        self.accept()
