"""Tests for ItemPriceBook (상재가 default / 육의전가 override), start/stop session freeze, and ItemPriceDialog."""

from __future__ import annotations

import os
import struct
import tempfile
import time
import unittest
from pathlib import Path

from core.analytics import SessionAnalytics
from core.events import CombatEvent, DropEvent, MarketEvent
from core.item_pricing import ItemPriceBook, format_korean_unit, parse_korean_price
from core.village_prices import VillagePriceCatalog


def _make_village_file(entries: list[tuple[int, int, int, int]]) -> bytes:
    header = b"\x58\x06\x08\x00\x04\x00\x00\x00" + struct.pack("<H", len(entries))
    return header + b"".join(struct.pack("<IIII", *e) for e in entries)


class TestItemPriceBookAndSession(unittest.TestCase):
    def test_parse_korean_price(self) -> None:
        self.assertEqual(parse_korean_price("1,200,000"), 1_200_000)
        self.assertEqual(parse_korean_price("150만"), 1_500_000)
        self.assertEqual(parse_korean_price("1.8억"), 180_000_000)
        self.assertEqual(parse_korean_price("5천"), 5_000)
        with self.assertRaises(ValueError):
            parse_korean_price("abc")

    def test_format_korean_unit_two_decimals_truncated(self) -> None:
        self.assertEqual(format_korean_unit(0), "0")
        self.assertEqual(format_korean_unit(3_274), "3,274")
        self.assertEqual(format_korean_unit(12_340), "1만")
        self.assertEqual(format_korean_unit(26_570), "2만")
        self.assertEqual(format_korean_unit(390_000), "39만")
        self.assertEqual(format_korean_unit(52_187_680, signed=True), "+5,218만")
        self.assertEqual(format_korean_unit(112_000_000), "1.12억")
        self.assertEqual(format_korean_unit(433_090_560, signed=True), "+4.33억")
        self.assertEqual(format_korean_unit(1_250_000_000_000), "1.25조")

    def test_import_catalog_csv_and_json_preserves_market_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            book_path = Path(tmpdir) / "prices.json"
            csv_path = Path(tmpdir) / "catalog.csv"
            csv_path.write_text(
                "item_id,name,shop_price\n9575,기억의조각,125000\n7077,신수의근원,8만\n",
                encoding="utf-8",
            )
            book = ItemPriceBook(path=book_path)
            book.set_market_price(9575, 500_000)
            imported = book.import_catalog_file(csv_path)
            self.assertEqual(imported, 2)
            self.assertEqual(book.resolve_name(9575), "기억의조각")
            self.assertEqual(book.resolve_price(9575), (500_000, "육의전가"))
            self.assertEqual(book.get_shop_price(9575), 125_000)
            self.assertEqual(book.resolve_name(7077), "신수의근원")
            self.assertEqual(book.resolve_price(7077), (80_000, "상재가"))

    def test_online_text_anchor_propagates_contiguous_patch_block(self) -> None:
        from core.text_anchor import OnlineTextAnchorMatcher

        matcher = OnlineTextAnchorMatcher()
        if matcher.entry_count == 0:
            self.skipTest("data/online_text_index.json 파일이 없어 건너뜁니다.")

        with tempfile.TemporaryDirectory() as tmpdir:
            book = ItemPriceBook(path=Path(tmpdir) / "anchor_prices.json")
            # Pre-seed learned shop prices without names
            book.learn_shop_price(7074, 600_000)
            book.learn_shop_price(7076, 439_999)
            book.learn_shop_price(7078, 360_000)
            book.set_shop_mode(7077, shop_price_override=390_000, name="부서진 팔찌")

            added = book.propagate_names_from_anchor(7077, "부서진 팔찌", matcher=matcher)
            self.assertEqual(len(added), 12)
            # Names filled automatically while learned shop prices are preserved!
            self.assertEqual(book.resolve_name(7074), "루드라의 끊어진 활")
            self.assertEqual(book.resolve_price(7074), (600_000, "상재가"))
            self.assertEqual(book.resolve_name(7076), "건달바의 부서진 시타르")
            self.assertEqual(book.resolve_price(7076), (439_999, "상재가"))
            self.assertEqual(book.resolve_name(7078), "마후라가의 부서진 목걸이")
            self.assertEqual(book.resolve_price(7078), (360_000, "상재가"))
            self.assertEqual(book.resolve_name(7086), "깨진 독니")
            # Must NOT bleed into descriptions (7087) or NPC names (7073)
            self.assertNotIn(7073, added)
            self.assertNotIn(7087, added)

    def test_shop_bonus_30pct_applies_to_village_auto_price_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vdir = tmp / "Assets" / "Data" / "VillageItem"
            vdir.mkdir(parents=True)
            # VillageItem base sell price = 100,000
            (vdir / "101").write_bytes(_make_village_file([(4576, 100, 110_000, 100_000)]))

            catalog = VillagePriceCatalog.from_game_dir(tmp)
            book = ItemPriceBook(path=tmp / "prices.json", village_catalog=catalog, shop_bonus_pct=30)

            # Auto VillageItem shop price applies +30% -> 130,000
            self.assertEqual(book.resolve_price(4576), (130_000, "상재가"))

            # Explicit manual shop_price_override stays exact (not double-multiplied)
            book.set_shop_mode(7077, shop_price_override=390_000, name="부서진 팔찌")
            self.assertEqual(book.resolve_price(7077), (390_000, "상재가"))

            # MapDictDialog saves map & monster names cleanly
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            from PyQt6.QtWidgets import QApplication
            from ui.map_dict_dialog import MapDictDialog, load_gersang_dict

            app = QApplication.instance() or QApplication([])
            dict_path = tmp / "dict.json"
            dlg = MapDictDialog(map_id=302, monster_ids=[15434], dict_path=dict_path)
            dlg._map_edit.setText("원망의성")
            dlg._monster_edits[15434].setText("건달바의혼(水)")
            dlg._on_save()
            app.processEvents()

            saved = load_gersang_dict(dict_path)
            self.assertEqual(saved["maps"]["302"], "원망의성")
            self.assertEqual(saved["monsters"]["15434"], "건달바의혼(水)")

    def test_default_shop_and_custom_market_reprice(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vdir = tmp / "Assets" / "Data" / "VillageItem"
            vdir.mkdir(parents=True)
            (vdir / "101").write_bytes(_make_village_file([(4576, 100, 100_000, 90_000)]))

            catalog = VillagePriceCatalog.from_game_dir(tmp)
            book_path = tmp / "item_prices.json"
            book = ItemPriceBook(path=book_path, village_catalog=catalog)

            # Default must be 상재가 (90,000)
            self.assertEqual(book.resolve_price(4576), (90_000, "상재가"))

            # Analytics ingests 2 drops at 상재가 -> 180,000
            analytics = SessionAnalytics(start_measuring=True)
            analytics.ingest(
                DropEvent(
                    timestamp=10.0,
                    opcode=0x2777,
                    item_id=4576,
                    item_name="ITEM#4576",
                    quantity=2,
                    unit_value=90_000,
                ),
                price_source="상재가",
            )
            self.assertEqual(analytics.snapshot().total_drop_value, 180_000)
            self.assertEqual(analytics.snapshot().drops[0].price_source, "상재가")

            # User switches item 4576 to 육의전가 1,500,000 with Korean name
            book.set_market_price(4576, 1_500_000, name="봉인의돌")
            analytics.reprice_all_from_book(book)

            snap = analytics.snapshot()
            self.assertEqual(snap.total_drop_value, 3_000_000)
            self.assertEqual(snap.drops[0].item_name, "봉인의돌")
            self.assertEqual(snap.drops[0].price_source, "육의전가")

            # Verify persistence across reload
            reloaded = ItemPriceBook(path=book_path, village_catalog=catalog)
            self.assertEqual(reloaded.resolve_price(4576), (1_500_000, "육의전가"))
            self.assertEqual(reloaded.resolve_name(4576), "봉인의돌")

            # Revert to 상재가
            reloaded.set_shop_mode(4576)
            self.assertEqual(reloaded.resolve_price(4576), (90_000, "상재가"))

    def test_start_and_stop_hunting_freezes_combat_but_allows_market(self) -> None:
        analytics = SessionAnalytics(start_measuring=False)
        analytics.ingest(CombatEvent(timestamp=1.0, opcode=0x0FA4, exp_gained=5000))
        self.assertEqual(analytics.snapshot().total_exp, 0)

        # Market search still captured while hunting stopped
        analytics.ingest(
            MarketEvent(timestamp=2.0, opcode=0x321F, item_id=4958, item_name="ITEM#4958", unit_price=1_000_000)
        )
        self.assertEqual(len(analytics.snapshot().market_items), 1)

        analytics.start_hunting()
        analytics.ingest(CombatEvent(timestamp=3.0, opcode=0x0FA4, exp_gained=10_000, source_name="[00] 샤빠"))
        time.sleep(0.05)
        analytics.stop_hunting()
        frozen_elapsed = analytics.snapshot().elapsed_sec
        time.sleep(0.05)
        # Elapsed time stays frozen after stop_hunting()
        self.assertAlmostEqual(analytics.snapshot().elapsed_sec, frozen_elapsed, places=3)

        # Further combat ignored while stopped
        analytics.ingest(CombatEvent(timestamp=4.0, opcode=0x0FA4, exp_gained=99_999, source_name="[00] 샤빠"))
        self.assertEqual(analytics.snapshot().total_exp, 10_000)

    def test_item_price_dialog_offscreen(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from ui.price_dialog import ItemPriceDialog

        _app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            book = ItemPriceBook(path=Path(tmpdir) / "prices.json")
            dlg = ItemPriceDialog(
                item_id=6843,
                price_book=book,
                current_name="ITEM#6843",
                observed_market_price=2_500_000,
                prefer_market_mode=True,
            )
            dlg._name_edit.setText("테스트드랍템")
            dlg._market_edit.setText("250만")
            dlg._on_accept()
            self.assertEqual(dlg.result_mode, "market")
            self.assertEqual(dlg.result_price, 2_500_000)
            self.assertEqual(dlg.result_name, "테스트드랍템")
            self.assertEqual(book.resolve_price(6843), (2_500_000, "육의전가"))
            dlg.close()


if __name__ == "__main__":
    unittest.main()
