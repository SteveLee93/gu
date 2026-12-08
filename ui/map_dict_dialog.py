"""Dialog and JSON store for naming Gersang maps (맵 #302 -> 원망의성) and monsters (MON#15434)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCompleter,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core.parser.gersang_parser import DEFAULT_DICT_PATH
from ui.price_dialog import _load_autocomplete_names
from ui.styles import DARK_DIALOG_STYLESHEET


def load_gersang_dict(path: str | Path = DEFAULT_DICT_PATH) -> dict[str, dict[str, str]]:
    """Load `data/gersang_dict.json` preserving `maps`, `monsters`, and `items` sections."""
    p = Path(path)
    base: dict[str, dict[str, str]] = {"maps": {}, "monsters": {}, "items": {}}
    if not p.exists():
        return base
    try:
        raw: Any = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for section in ("maps", "monsters", "items"):
                sec_data = raw.get(section)
                if isinstance(sec_data, dict):
                    base[section] = {str(k): str(v) for k, v in sec_data.items() if str(v).strip()}
    except Exception:
        pass
    return base


def save_gersang_dict(
    data: dict[str, dict[str, str]],
    path: str | Path = DEFAULT_DICT_PATH,
) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


class MapDictDialog(QDialog):
    """Quick dialog for naming the current map ID and visible field monsters with autocomplete."""

    def __init__(
        self,
        *,
        map_id: int,
        monster_ids: list[int],
        dict_path: str | Path = DEFAULT_DICT_PATH,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._map_id = map_id
        self._monster_ids = monster_ids
        self._dict_path = Path(dict_path)
        self._dict_data = load_gersang_dict(self._dict_path)
        self._monster_edits: dict[int, QLineEdit] = {}

        self.setWindowTitle("현재 맵 / 몬스터 이름 등록")
        self.setMinimumWidth(440)
        self.setStyleSheet(DARK_DIALOG_STYLESHEET)
        self._build_ui()

    @property
    def updated_dict(self) -> dict[str, dict[str, str]]:
        return self._dict_data

    def _make_autocomplete_edit(self, initial: str, placeholder: str) -> QLineEdit:
        edit = QLineEdit(initial)
        edit.setPlaceholderText(placeholder)
        ac_names = _load_autocomplete_names()
        if ac_names:
            comp = QCompleter(ac_names, edit)
            comp.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
            comp.setFilterMode(Qt.MatchFlag.MatchContains)
            comp.setMaxVisibleItems(10)
            edit.setCompleter(comp)
        return edit

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setSpacing(8)

        hint = QLabel(
            "현재 맵과 필드에 보이는 몬스터의 한글 이름을 한 번만 등록하면\n"
            "맵 HUD·미니 HUD·캘린더 사냥터명에 영구적으로 자동 반영됩니다."
        )
        hint.setObjectName("HintLabel")
        root.addWidget(hint)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        form = QFormLayout(inner)

        cur_map_name = self._dict_data["maps"].get(str(self._map_id), "")
        self._map_edit = self._make_autocomplete_edit(
            cur_map_name,
            f"예: 원망의성 (비워두면 맵 #{self._map_id})",
        )
        form.addRow(f"맵 #{self._map_id} 이름:", self._map_edit)

        for mid in self._monster_ids:
            cur_m = self._dict_data["monsters"].get(str(mid), "")
            ed = self._make_autocomplete_edit(
                cur_m,
                f"예: 건달바의혼(水) (비워두면 MON#{mid})",
            )
            self._monster_edits[mid] = ed
            form.addRow(f"MON#{mid} 이름:", ed)

        if not self._monster_ids:
            empty_lbl = QLabel("현재 맵에 포착된 몬스터가 없습니다.")
            empty_lbl.setStyleSheet("color: #888; font-size: 11px;")
            form.addRow("", empty_lbl)

        scroll.setWidget(inner)
        root.addWidget(scroll, 1)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("저장 및 적용")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("취소")
        buttons.accepted.connect(self._on_save)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _on_save(self) -> None:
        map_txt = self._map_edit.text().strip()
        if self._map_id > 0:
            if map_txt:
                self._dict_data["maps"][str(self._map_id)] = map_txt
            else:
                self._dict_data["maps"].pop(str(self._map_id), None)

        for mid, ed in self._monster_edits.items():
            txt = ed.text().strip()
            if txt:
                self._dict_data["monsters"][str(mid)] = txt
            else:
                self._dict_data["monsters"].pop(str(mid), None)

        save_gersang_dict(self._dict_data, self._dict_path)
        self.accept()
