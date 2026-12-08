"""Unit tests for Gersang local VillageItem (상재가) binary loader."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from core.parser import GersangParser
from core.village_prices import VillagePriceCatalog


def make_village_file(entries: list[tuple[int, int, int, int]]) -> bytes:
    header = b"\x58\x06\x08\x00\x04\x00\x00\x00" + struct.pack("<H", len(entries))
    body = b"".join(struct.pack("<IIII", *e) for e in entries)
    return header + body


class TestVillagePriceCatalog(unittest.TestCase):
    def test_load_village_dir_aggregates_best_sell_price(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            game_dir = Path(tmpdir)
            vdir = game_dir / "Assets" / "Data" / "VillageItem"
            vdir.mkdir(parents=True)

            # Village 101: item 4576 sell=3,000,000; item 19 sell=156
            (vdir / "101").write_bytes(
                make_village_file(
                    [
                        (4576, 1000, 3_333_333, 3_000_000),
                        (19, 65000, 162, 156),
                    ]
                )
            )
            # Village 632: item 4576 has higher sell=3,285,751
            (vdir / "632").write_bytes(
                make_village_file(
                    [
                        (4576, 27391, 3_650_834, 3_285_751),
                    ]
                )
            )
            # Index file "0" should be skipped cleanly
            (vdir / "0").write_bytes(b"\x00" * 64)

            catalog = VillagePriceCatalog.from_game_dir(game_dir)
            self.assertEqual(catalog.village_files_loaded, 2)
            self.assertEqual(catalog.total_rows_loaded, 3)
            self.assertEqual(catalog.item_count, 2)

            entry = catalog.get(4576)
            self.assertIsNotNone(entry)
            assert entry is not None
            self.assertEqual(entry.best_sell_price, 3_285_751)
            self.assertEqual(entry.min_sell_price, 3_000_000)
            self.assertEqual(entry.best_buy_price, 3_650_834)
            self.assertEqual(entry.best_village_id, "632")
            self.assertEqual(entry.village_count, 2)

            parser = GersangParser(game_dir=game_dir)
            self.assertEqual(parser.resolve_shop_sell_price(4576), 3_285_751)
            self.assertEqual(parser.resolve_shop_sell_price(999999), 0)


if __name__ == "__main__":
    unittest.main()
