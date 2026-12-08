"""Read-only loader for Gersang local village shop (상재가) cache files.

Reads `Assets/Data/VillageItem/*` strictly in read-only mode.
Observed binary format per village file (e.g., `101`, `632`):
    - Header (10 bytes): `[0..7] metadata`, `[8..9] uint16 LE item_count`
    - Records (`item_count` x 16 bytes, each 4 x uint32 LE):
        `[item_id][stock][buy_price][sell_price]`
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_GAME_DIR = r"C:\AKInteractive\Test\AKInteractive\GerTest"


@dataclass(frozen=True, slots=True)
class VillageItemPrice:
    """Aggregated NPC shop (상재) price summary for one item_id across cached villages."""

    item_id: int
    best_sell_price: int
    min_sell_price: int
    best_buy_price: int
    best_village_id: str
    total_stock: int
    village_count: int


class VillagePriceCatalog:
    """In-memory lookup table of Gersang NPC shop (상재) prices loaded from VillageItem/."""

    def __init__(self) -> None:
        self._items: dict[int, VillageItemPrice] = {}
        self._village_files_loaded: int = 0
        self._total_rows_loaded: int = 0

    @property
    def item_count(self) -> int:
        return len(self._items)

    @property
    def village_files_loaded(self) -> int:
        return self._village_files_loaded

    @property
    def total_rows_loaded(self) -> int:
        return self._total_rows_loaded

    def get(self, item_id: int) -> VillageItemPrice | None:
        return self._items.get(item_id)

    def get_best_sell_price(self, item_id: int) -> int:
        entry = self._items.get(item_id)
        return entry.best_sell_price if entry is not None else 0

    def all_items(self) -> list[VillageItemPrice]:
        return sorted(self._items.values(), key=lambda x: x.best_sell_price, reverse=True)

    @classmethod
    def from_game_dir(cls, game_dir: str | Path) -> VillagePriceCatalog:
        """Load all `Assets/Data/VillageItem/*` files under `game_dir` (read-only)."""
        catalog = cls()
        vdir = Path(game_dir) / "Assets" / "Data" / "VillageItem"
        if not vdir.exists() or not vdir.is_dir():
            return catalog
        catalog.load_village_dir(vdir)
        return catalog

    def load_village_dir(self, village_dir: str | Path) -> int:
        """Parse all village shop binary files in `village_dir`."""
        vdir = Path(village_dir)
        if not vdir.exists() or not vdir.is_dir():
            return 0

        # Temporary aggregation: item_id -> [best_sell, min_sell, best_buy, best_village, stock_sum, count]
        agg: dict[int, list[int | str]] = {}
        files_loaded = 0
        rows_loaded = 0

        for path in vdir.iterdir():
            if not path.is_file() or path.name == "0":
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if len(data) < 10:
                continue

            count = int.from_bytes(data[8:10], "little")
            if 10 + count * 16 != len(data):
                continue

            files_loaded += 1
            for idx in range(count):
                off = 10 + idx * 16
                item_id = int.from_bytes(data[off : off + 4], "little")
                stock = int.from_bytes(data[off + 4 : off + 8], "little")
                buy_price = int.from_bytes(data[off + 8 : off + 12], "little")
                sell_price = int.from_bytes(data[off + 12 : off + 16], "little")
                rows_loaded += 1

                cur = agg.get(item_id)
                if cur is None:
                    agg[item_id] = [sell_price, sell_price, buy_price, path.name, stock, 1]
                else:
                    if sell_price > int(cur[0]):
                        cur[0] = sell_price
                        cur[2] = buy_price
                        cur[3] = path.name
                    if sell_price < int(cur[1]):
                        cur[1] = sell_price
                    cur[4] = int(cur[4]) + stock
                    cur[5] = int(cur[5]) + 1

        self._items = {
            iid: VillageItemPrice(
                item_id=iid,
                best_sell_price=int(vals[0]),
                min_sell_price=int(vals[1]),
                best_buy_price=int(vals[2]),
                best_village_id=str(vals[3]),
                total_stock=int(vals[4]),
                village_count=int(vals[5]),
            )
            for iid, vals in agg.items()
        }
        self._village_files_loaded = files_loaded
        self._total_rows_loaded = rows_loaded
        logger.info(
            "Loaded %d Gersang village shop items from %d files (%d rows)",
            len(self._items),
            files_loaded,
            rows_loaded,
        )
        return len(self._items)
