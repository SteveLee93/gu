"""Dialog for configuring an item's display name and 상재가 vs 육의전가 pricing."""

from __future__ import annotations

import json
from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QCompleter,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from core.item_pricing import ItemPriceBook, PriceMode, parse_korean_price
from ui.styles import DARK_DIALOG_STYLESHEET

_AUTOCOMPLETE_PATH = Path(__file__).resolve().parent.parent / "data" / "gersang_names_autocomplete.json"
_AUTOCOMPLETE_CACHE: list[str] | None = None


def _load_autocomplete_names() -> list[str]:
    global _AUTOCOMPLETE_CACHE
    if _AUTOCOMPLETE_CACHE is not None:
        return _AUTOCOMPLETE_CACHE
    if not _AUTOCOMPLETE_PATH.exists():
        _AUTOCOMPLETE_CACHE = []
        return _AUTOCOMPLETE_CACHE
    try:
        data = json.loads(_AUTOCOMPLETE_PATH.read_text(encoding="utf-8"))
        _AUTOCOMPLETE_CACHE = [str(x) for x in data if isinstance(x, str)] if isinstance(data, list) else []
    except Exception:
        _AUTOCOMPLETE_CACHE = []
    return _AUTOCOMPLETE_CACHE


class ItemPriceDialog(QDialog):
    """Modal dialog allowing the user to set an item's custom 육의전가 or revert to 상재가."""

    def __init__(
        self,
        *,
        item_id: int,
        price_book: ItemPriceBook,
        current_name: str = "",
        observed_market_price: int = 0,
        prefer_market_mode: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._item_id = item_id
        self._price_book = price_book
        self._observed_market_price = observed_market_price
        self._result_mode: PriceMode = "shop"
        self._result_price: int = 0
        self._result_name: str = current_name
        self._propagated_names: dict[int, str] = {}

        self.setWindowTitle(f"아이템 가격 설정 (ITEM#{item_id})")
        self.setMinimumWidth(440)
        self.setStyleSheet(DARK_DIALOG_STYLESHEET)
        self._build_ui(current_name, prefer_market_mode)

    @property
    def result_mode(self) -> PriceMode:
        return self._result_mode

    @property
    def result_price(self) -> int:
        return self._result_price

    @property
    def result_name(self) -> str:
        return self._result_name

    @property
    def propagated_names(self) -> dict[int, str]:
        return dict(self._propagated_names)

    def _build_ui(self, current_name: str, prefer_market_mode: bool) -> None:
        ov = self._price_book.get_override(self._item_id)
        auto_shop_price = self._price_book.get_auto_shop_price(self._item_id)
        cur_shop_price = self._price_book.get_shop_price(self._item_id)
        saved_market_price = ov.market_price if ov is not None else 0
        default_market_price = (
            self._observed_market_price if self._observed_market_price > 0 else saved_market_price
        )

        root = QVBoxLayout(self)
        root.setSpacing(10)

        form = QFormLayout()
        form.addRow("아이템 코드:", QLabel(f"ITEM#{self._item_id}"))

        self._name_edit = QLineEdit(
            self._price_book.resolve_name(self._item_id, fallback=current_name)
        )
        self._name_edit.setPlaceholderText("원하는 한글 아이템명 입력 (자동완성 지원, 예: 기억의조각)")
        ac_names = _load_autocomplete_names()
        if ac_names:
            completer = QCompleter(ac_names, self._name_edit)
            completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
            completer.setFilterMode(Qt.MatchFlag.MatchContains)
            completer.setMaxVisibleItems(10)
            self._name_edit.setCompleter(completer)
        form.addRow("아이템 이름:", self._name_edit)

        bonus_pct = self._price_book.shop_bonus_pct
        bonus_tag = f" · 상재 +{bonus_pct}%" if bonus_pct > 0 else ""
        shop_hint = (
            f"{auto_shop_price:,} 냥 (거상 마을 데이터{bonus_tag})"
            if auto_shop_price > 0
            else f"로컬 마을 데이터 없음 (직접 입력 · 현재 상재 기준 +{bonus_pct}%)"
        )
        form.addRow("자동 상재가:", QLabel(shop_hint))

        if self._observed_market_price > 0:
            mkt_row = QHBoxLayout()
            mkt_lbl = QLabel(f"{self._observed_market_price:,} 냥 (육의전 최저가)")
            btn_fill = QPushButton("최저가 채우기")
            btn_fill.clicked.connect(self._fill_observed_market_price)
            mkt_row.addWidget(mkt_lbl, 1)
            mkt_row.addWidget(btn_fill)
            form.addRow("육의전 최저가:", mkt_row)

        root.addLayout(form)

        # Price mode selection
        self._radio_shop = QRadioButton("상재가 기준으로 계산 (기본)")
        self._radio_market = QRadioButton("육의전가로 직접 설정")
        grp = QButtonGroup(self)
        grp.addButton(self._radio_shop)
        grp.addButton(self._radio_market)

        root.addWidget(self._radio_shop)
        shop_input_row = QHBoxLayout()
        shop_input_row.addSpacing(22)
        shop_input_row.addWidget(QLabel("상재가:"))
        self._shop_edit = QLineEdit(str(cur_shop_price) if cur_shop_price > 0 else "0")
        self._shop_edit.setPlaceholderText("예: 120000 또는 12만")
        shop_input_row.addWidget(self._shop_edit, 1)
        root.addLayout(shop_input_row)

        root.addWidget(self._radio_market)
        mkt_input_row = QHBoxLayout()
        mkt_input_row.addSpacing(22)
        mkt_input_row.addWidget(QLabel("육의전가:"))
        self._market_edit = QLineEdit(str(default_market_price) if default_market_price > 0 else "")
        self._market_edit.setPlaceholderText("예: 1800000, 180만, 1.5억")
        mkt_input_row.addWidget(self._market_edit, 1)
        root.addLayout(mkt_input_row)

        hint = QLabel("※ '150만', '1.8억', '1,200,000' 형식으로 입력할 수 있습니다.")
        hint.setObjectName("HintLabel")
        root.addWidget(hint)

        self._chk_propagate = QCheckBox(
            "같은 패치 블록의 주변 아이템 코드 이름도 자동 매칭 (OnlineText 규칙)"
        )
        self._chk_propagate.setChecked(True)
        self._chk_propagate.setToolTip(
            "예: 부서진 팔찌(7077) 1개만 등록하면 같은 블록의 7074~7086 전리품 이름을 자동으로 채워줍니다."
        )
        root.addWidget(self._chk_propagate)

        use_market = prefer_market_mode or (ov is not None and ov.mode == "market")
        if use_market:
            self._radio_market.setChecked(True)
        else:
            self._radio_shop.setChecked(True)

        self._radio_shop.toggled.connect(self._sync_enabled)
        self._sync_enabled()

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("적용 및 저장")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("취소")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _sync_enabled(self) -> None:
        is_shop = self._radio_shop.isChecked()
        self._shop_edit.setEnabled(is_shop)
        self._market_edit.setEnabled(not is_shop)

    def _fill_observed_market_price(self) -> None:
        self._radio_market.setChecked(True)
        self._market_edit.setText(str(self._observed_market_price))

    def _on_accept(self) -> None:
        name_text = self._name_edit.text().strip()
        try:
            if self._radio_market.isChecked():
                price = parse_korean_price(self._market_edit.text())
                if price <= 0:
                    QMessageBox.warning(
                        self,
                        "금액 입력 필요",
                        "육의전가를 1냥 이상 입력해 주세요. (예: 150만, 1800000)",
                    )
                    return
                self._price_book.set_market_price(self._item_id, price, name=name_text)
                self._result_mode = "market"
                self._result_price = price
            else:
                shop_price = parse_korean_price(self._shop_edit.text())
                auto_shop = self._price_book.get_auto_shop_price(self._item_id)
                shop_override = shop_price if shop_price != auto_shop else 0
                self._price_book.set_shop_mode(
                    self._item_id,
                    shop_price_override=shop_override,
                    name=name_text,
                )
                self._result_mode = "shop"
                self._result_price = self._price_book.get_shop_price(self._item_id)
        except ValueError as exc:
            QMessageBox.warning(self, "금액 형식 오류", str(exc))
            return

        if self._chk_propagate.isChecked() and name_text and not name_text.upper().startswith("ITEM#"):
            self._propagated_names = self._price_book.propagate_names_from_anchor(
                self._item_id, name_text
            )

        self._result_name = self._price_book.resolve_name(self._item_id, fallback=name_text)
        self.accept()
