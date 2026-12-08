"""Persistent item price & name book supporting default 상재가 and custom 육의전가 overrides.

Default policy (per user preference):
- Every dropped item is valued by its NPC shop sell price (`상재가`) from Gersang's
  local `VillageItem` cache by default.
- When the user explicitly sets a Yuk-ui-jeon price (`육의전가`) for an item
  (either manually or directly from a Yuk-ui-jeon search result), that item uses
  the custom `육의전가` and is persisted to `data/item_prices.json`.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from core.village_prices import VillagePriceCatalog

PriceMode = Literal["shop", "market"]
PriceSourceLabel = Literal["상재가", "육의전가"]

DEFAULT_PRICE_BOOK_PATH = Path(__file__).resolve().parent.parent / "data" / "item_prices.json"

_KR_PRICE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(억|만|천)?\s*냥?\s*$")


def format_korean_unit(value: int | float, *, signed: bool = False) -> str:
    """Format large integers into Korean 조/억/만 units.

    - 조/억: truncated to 2 decimal places (e.g., 112_000_000 -> "1.12억")
    - 만: integer only, truncated (e.g., 52_187_680 -> "5,218만", 390_000 -> "39만")
    - < 1만: comma-formatted integer (e.g., 3_274 -> "3,274")
    """
    n = int(round(value))
    abs_n = abs(n)
    sign = "-" if n < 0 else ("+" if signed and n > 0 else "")

    if abs_n >= 1_000_000_000_000:
        scaled = (abs_n * 100) // 1_000_000_000_000
        return f"{sign}{scaled / 100:,.2f}조"
    if abs_n >= 100_000_000:
        scaled = (abs_n * 100) // 100_000_000
        return f"{sign}{scaled / 100:,.2f}억"
    if abs_n >= 10_000:
        return f"{sign}{abs_n // 10_000:,}만"
    return f"{sign}{abs_n:,}"


def parse_korean_price(text: str) -> int:
    """Parse numeric or Korean shorthand price strings (e.g., '150만', '1.8억', '1,200,000')."""
    cleaned = text.replace(",", "").replace(" ", "").strip()
    if not cleaned:
        return 0
    if cleaned.isdigit():
        return int(cleaned)
    m = _KR_PRICE_RE.match(cleaned)
    if not m:
        raise ValueError(f"유효한 금액 형식이 아닙니다: {text!r} (예: 1500000, 150만, 1.8억)")
    num = float(m.group(1))
    unit = m.group(2) or ""
    mult = 100_000_000 if unit == "억" else 10_000 if unit == "만" else 1_000 if unit == "천" else 1
    return max(0, int(round(num * mult)))


@dataclass(slots=True)
class ItemPriceOverride:
    """User-configured pricing and display name for one Gersang item_id."""

    item_id: int
    name: str = ""
    mode: PriceMode = "shop"
    market_price: int = 0
    shop_price_override: int = 0


class ItemPriceBook:
    """Manages default 상재가 (VillageItem) + user-configured 육의전가 overrides."""

    def __init__(
        self,
        path: str | Path = DEFAULT_PRICE_BOOK_PATH,
        village_catalog: VillagePriceCatalog | None = None,
        *,
        shop_bonus_pct: int = 0,
    ) -> None:
        self._path = Path(path)
        self._village = village_catalog or VillagePriceCatalog()
        self._shop_bonus_pct = max(0, min(100, int(shop_bonus_pct)))
        self._overrides: dict[int, ItemPriceOverride] = {}
        self.load()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def village_catalog(self) -> VillagePriceCatalog:
        return self._village

    @property
    def shop_bonus_pct(self) -> int:
        return self._shop_bonus_pct

    def set_shop_bonus_pct(self, pct: int) -> None:
        self._shop_bonus_pct = max(0, min(100, int(pct)))

    def set_village_catalog(self, catalog: VillagePriceCatalog) -> None:
        self._village = catalog

    def load(self) -> None:
        self._overrides.clear()
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:
            return
        for key, val in raw.items():
            try:
                iid = int(key)
            except (TypeError, ValueError):
                continue
            if not isinstance(val, dict):
                continue
            mode_raw = str(val.get("mode") or "shop")
            mode: PriceMode = "market" if mode_raw == "market" else "shop"
            self._overrides[iid] = ItemPriceOverride(
                item_id=iid,
                name=str(val.get("name") or ""),
                mode=mode,
                market_price=max(0, int(val.get("market_price") or 0)),
                shop_price_override=max(0, int(val.get("shop_price_override") or 0)),
            )

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {str(iid): asdict(entry) for iid, entry in sorted(self._overrides.items())}
        self._path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def get_override(self, item_id: int) -> ItemPriceOverride | None:
        return self._overrides.get(item_id)

    def get_auto_shop_price(self, item_id: int) -> int:
        """Return VillageItem base sell price adjusted by `shop_bonus_pct` (e.g., +30%)."""
        base = self._village.get_best_sell_price(item_id)
        if base <= 0:
            return 0
        if self._shop_bonus_pct <= 0:
            return base
        return int(base * (100 + self._shop_bonus_pct) // 100)

    def get_shop_price(self, item_id: int) -> int:
        ov = self._overrides.get(item_id)
        if ov is not None and ov.shop_price_override > 0:
            return ov.shop_price_override
        return self.get_auto_shop_price(item_id)

    def resolve_name(self, item_id: int, fallback: str = "") -> str:
        ov = self._overrides.get(item_id)
        if ov is not None and ov.name.strip():
            return ov.name.strip()
        if fallback:
            return fallback
        return f"ITEM#{item_id}"

    def resolve_price(self, item_id: int) -> tuple[int, PriceSourceLabel]:
        """Return `(unit_price, '육의전가' | '상재가')` honoring user preference."""
        ov = self._overrides.get(item_id)
        if ov is not None and ov.mode == "market" and ov.market_price > 0:
            return ov.market_price, "육의전가"
        return self.get_shop_price(item_id), "상재가"

    def set_market_price(
        self,
        item_id: int,
        market_price: int,
        *,
        name: str | None = None,
    ) -> ItemPriceOverride:
        """Set an item to use a custom Yuk-ui-jeon (육의전가) price and save."""
        existing = self._overrides.get(item_id)
        final_name = name.strip() if name is not None else (existing.name if existing else "")
        shop_ov = existing.shop_price_override if existing else 0
        entry = ItemPriceOverride(
            item_id=item_id,
            name=final_name,
            mode="market",
            market_price=max(0, int(market_price)),
            shop_price_override=shop_ov,
        )
        self._overrides[item_id] = entry
        self.save()
        return entry

    def set_shop_mode(
        self,
        item_id: int,
        *,
        shop_price_override: int | None = None,
        name: str | None = None,
    ) -> ItemPriceOverride:
        """Switch an item back to 상재가 mode (optionally with manual 상재가/name) and save."""
        existing = self._overrides.get(item_id)
        final_name = name.strip() if name is not None else (existing.name if existing else "")
        market_p = existing.market_price if existing else 0
        shop_ov = (
            max(0, int(shop_price_override))
            if shop_price_override is not None
            else (existing.shop_price_override if existing else 0)
        )
        entry = ItemPriceOverride(
            item_id=item_id,
            name=final_name,
            mode="shop",
            market_price=market_p,
            shop_price_override=shop_ov,
        )
        self._overrides[item_id] = entry
        self.save()
        return entry

    def learn_shop_price(self, item_id: int, shop_price: int) -> bool:
        """Auto-learn a verified NPC shop sell price (상재가) from live shop-sell packets.

        Preserves any existing custom item name and preserves `mode='market'` if the user
        explicitly configured a 육의전가 override. Returns True when the stored value changed.
        """
        price = max(0, int(shop_price))
        if item_id <= 0 or price <= 0:
            return False
        existing = self._overrides.get(item_id)
        if existing is not None and existing.shop_price_override > 0:
            # Preserve user's existing shop price (e.g., 상재 스킬 보너스 단가)
            return False
        entry = ItemPriceOverride(
            item_id=item_id,
            name=existing.name if existing is not None else "",
            mode=existing.mode if existing is not None else "shop",
            market_price=existing.market_price if existing is not None else 0,
            shop_price_override=price,
        )
        self._overrides[item_id] = entry
        self.save()
        return True

    def propagate_names_from_anchor(
        self,
        item_id: int,
        item_name: str,
        *,
        matcher: object | None = None,
    ) -> dict[int, str]:
        """Auto-fill neighboring unnamed item_ids in the same OnlineText patch block.

        Preserves all existing user-configured names, modes, and prices.
        Returns `{item_id: name}` for every sibling newly named.
        """
        cleaned = item_name.strip()
        if item_id <= 0 or not cleaned:
            return {}
        if matcher is None:
            from core.text_anchor import get_default_anchor_matcher

            matcher = get_default_anchor_matcher()

        candidates: dict[int, str] = matcher.propagate_from_anchor(item_id, cleaned)  # type: ignore[attr-defined]
        added: dict[int, str] = {}
        for sib_id, sib_name in candidates.items():
            if sib_id == item_id or sib_id <= 0 or not sib_name:
                continue
            existing = self._overrides.get(sib_id)
            if existing is not None and existing.name.strip():
                continue
            self._overrides[sib_id] = ItemPriceOverride(
                item_id=sib_id,
                name=sib_name,
                mode=existing.mode if existing is not None else "shop",
                market_price=existing.market_price if existing is not None else 0,
                shop_price_override=existing.shop_price_override if existing is not None else 0,
            )
            added[sib_id] = sib_name

        if added:
            self.save()
        return added

    def import_catalog_file(self, path: str | Path) -> int:
        """Bulk-import item names & shop prices from a CSV or JSON file.

        Supported CSV headers (UTF-8 / UTF-8-SIG / CP949):
            item_id, name, shop_price [, market_price]
        Supported JSON formats:
            - {"9575": {"name": "...", "shop_price": 12000}}
            - [{"item_id": 9575, "name": "...", "shop_price": 12000}]
        Existing user-configured `market` overrides are preserved.
        """
        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(f"사전 파일을 찾을 수 없습니다: {file_path}")

        rows: list[tuple[int, str, int, int]] = []
        raw_bytes = file_path.read_bytes()
        text = ""
        for enc in ("utf-8-sig", "utf-8", "cp949"):
            try:
                text = raw_bytes.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if not text:
            raise ValueError("지원하지 않는 문자 인코딩입니다 (UTF-8 또는 CP949 필요).")

        if file_path.suffix.lower() == ".json":
            data = json.loads(text)
            if isinstance(data, dict):
                for k, v in data.items():
                    try:
                        iid = int(k)
                    except (TypeError, ValueError):
                        continue
                    if isinstance(v, str):
                        rows.append((iid, v.strip(), 0, 0))
                    elif isinstance(v, dict):
                        name = str(v.get("name") or "").strip()
                        sp = parse_korean_price(str(v.get("shop_price") or v.get("shop_price_override") or 0))
                        mp = parse_korean_price(str(v.get("market_price") or 0))
                        rows.append((iid, name, sp, mp))
            elif isinstance(data, list):
                for v in data:
                    if not isinstance(v, dict):
                        continue
                    try:
                        iid = int(v.get("item_id") or v.get("id") or 0)
                    except (TypeError, ValueError):
                        continue
                    if iid <= 0:
                        continue
                    name = str(v.get("name") or "").strip()
                    sp = parse_korean_price(str(v.get("shop_price") or v.get("shop_price_override") or 0))
                    mp = parse_korean_price(str(v.get("market_price") or 0))
                    rows.append((iid, name, sp, mp))
        else:
            reader = csv.DictReader(text.splitlines())
            for r in reader:
                if not r:
                    continue
                # Normalize column names flexibly
                norm = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
                id_raw = norm.get("item_id") or norm.get("id") or norm.get("코드") or ""
                if not id_raw.isdigit():
                    continue
                iid = int(id_raw)
                name = norm.get("name") or norm.get("item_name") or norm.get("아이템명") or norm.get("이름") or ""
                sp_raw = norm.get("shop_price") or norm.get("상재가") or "0"
                mp_raw = norm.get("market_price") or norm.get("육의전가") or "0"
                try:
                    sp = parse_korean_price(sp_raw)
                except ValueError:
                    sp = 0
                try:
                    mp = parse_korean_price(mp_raw)
                except ValueError:
                    mp = 0
                rows.append((iid, name, sp, mp))

        imported = 0
        for iid, name, sp, mp in rows:
            if iid <= 0 or (not name and sp <= 0 and mp <= 0):
                continue
            existing = self._overrides.get(iid)
            final_name = name or (existing.name if existing else "")
            final_shop = sp if sp > 0 else (existing.shop_price_override if existing else 0)
            if existing is not None and existing.mode == "market" and existing.market_price > 0:
                final_mode: PriceMode = "market"
                final_market = existing.market_price
            elif mp > 0:
                final_mode = "market"
                final_market = mp
            else:
                final_mode = "shop"
                final_market = existing.market_price if existing else 0
            self._overrides[iid] = ItemPriceOverride(
                item_id=iid,
                name=final_name,
                mode=final_mode,
                market_price=final_market,
                shop_price_override=final_shop,
            )
            imported += 1

        if imported > 0:
            self.save()
        return imported
