"""Step 15 tests: Portable ZIP Export / Import for saved user data (merge & overwrite modes)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from core.backup import export_user_data, import_user_data, inspect_backup_archive
from core.config import AppConfig, load_app_config, save_app_config
from core.events import MarketEvent
from core.item_pricing import ItemPriceBook
from core.shout_alerts import ShoutAlertManager
from storage.db import DatabaseManager
from ui.map_dict_dialog import load_gersang_dict, save_gersang_dict


class TestDataBackupExportImport(unittest.TestCase):
    def test_export_inspect_merge_and_overwrite_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            src = root / "src"
            dst = root / "dst"
            src.mkdir()
            dst.mkdir()

            # --- Prepare source data ---
            src_cfg_path = src / "config.json"
            src_db = DatabaseManager(src / "src.db")
            src_prices_path = src / "item_prices.json"
            src_shouts_path = src / "shout_alerts.json"
            src_dict_path = src / "gersang_dict.json"
            try:
                cfg = AppConfig(db_path=str(src / "src.db"))
                cfg.overlay.pinned_unit_name = "증장천왕"
                cfg.overlay.mini_width = 430
                cfg.launcher.saved_window_positions = {"client1": [120, 60]}
                save_app_config(cfg, src_cfg_path)

                src_db.save_hunting_session(
                    started_at=1000.0,
                    ended_at=4600.0,
                    hunting_ground="화룡의 둥지",
                    elapsed_sec=3600.0,
                    battle_count=120,
                    kill_count=600,
                    total_exp=200_000_000,
                    exp_per_hour=200_000_000.0,
                    total_gold=5_000_000,
                    total_drop_value=45_000_000,
                    total_revenue=50_000_000,
                    revenue_per_hour=50_000_000.0,
                    unit_exp=[{"unit_name": "[01] 증장천왕", "total_exp": 150_000_000}],
                    drops=[{"item_name": "봉인의돌", "count": 3, "total_value": 45_000_000}],
                    session_date="2026-12-08",
                    session_uid="uid-src-1",
                )
                src_db.save_event(
                    MarketEvent(
                        timestamp=2000.0,
                        opcode=0x321F,
                        direction="S2C",
                        item_id=8801,
                        item_name="봉인의돌",
                        unit_price=15_000_000,
                        quantity=2,
                        seller_name="상인A",
                        market_action="listing",
                        server_name="백호",
                    )
                )

                book = ItemPriceBook(path=src_prices_path)
                book.set_market_price(8801, 15_000_000, name="봉인의돌")

                shouts = ShoutAlertManager(path=src_shouts_path)
                shouts.add_keyword("봉인의돌")
                shouts.add_exclude_keyword("사기")

                save_gersang_dict(
                    {"maps": {"302": "원망의성"}, "monsters": {"15434": "원혼"}, "items": {}},
                    src_dict_path,
                )

                # Export to ZIP
                zip_path = root / "backup_test.zip"
                exp_summary = export_user_data(
                    zip_path,
                    config=cfg,
                    config_path=src_cfg_path,
                    db=src_db,
                    price_book_path=src_prices_path,
                    shout_alerts_path=src_shouts_path,
                    gersang_dict_path=src_dict_path,
                )
                self.assertTrue(zip_path.exists())
                self.assertEqual(exp_summary.hunting_sessions, 1)
                self.assertEqual(exp_summary.market_logs, 1)
                self.assertEqual(exp_summary.item_prices, 1)
                self.assertEqual(exp_summary.shout_keywords, 1)
                self.assertEqual(exp_summary.shout_exclude_keywords, 1)
                self.assertEqual(exp_summary.dict_maps, 1)
                self.assertEqual(exp_summary.dict_monsters, 1)
                self.assertTrue(exp_summary.has_config)

                # Confirm DPAPI accounts/web_profile are never inside archive
                with zipfile.ZipFile(zip_path, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("manifest.json", names)
                    self.assertNotIn("accounts.json", names)

                # Inspect archive before import
                preview = inspect_backup_archive(zip_path)
                self.assertEqual(preview.hunting_sessions, 1)
                self.assertIn("사냥 기록 세션: 1건", preview.format_korean_lines())
            finally:
                src_db.close()

            # --- Prepare destination with existing data to test MERGE & OVERWRITE ---
            dst_cfg_path = dst / "config.json"
            dst_db = DatabaseManager(dst / "dst.db")
            dst_prices_path = dst / "item_prices.json"
            dst_shouts_path = dst / "shout_alerts.json"
            dst_dict_path = dst / "gersang_dict.json"
            try:
                dst_cfg = AppConfig(db_path=str(dst / "dst.db"))
                dst_cfg.launcher.saved_window_positions = {"existing_client": [10, 20]}
                save_app_config(dst_cfg, dst_cfg_path)

                dst_db.save_hunting_session(
                    started_at=5000.0,
                    ended_at=6800.0,
                    hunting_ground="얼음성",
                    elapsed_sec=1800.0,
                    battle_count=50,
                    kill_count=200,
                    total_exp=80_000_000,
                    exp_per_hour=160_000_000.0,
                    total_gold=1_000_000,
                    total_drop_value=9_000_000,
                    total_revenue=10_000_000,
                    revenue_per_hour=20_000_000.0,
                    session_date="2026-12-07",
                    session_uid="uid-dst-existing",
                )
                dst_book = ItemPriceBook(path=dst_prices_path)
                dst_book.set_market_price(9999, 5_000_000, name="기존아이템")
                dst_shouts = ShoutAlertManager(path=dst_shouts_path)
                dst_shouts.add_keyword("기존키워드")
                save_gersang_dict({"maps": {"100": "한양"}, "monsters": {}, "items": {}}, dst_dict_path)

                # 1) MERGE import (run TWICE to verify idempotent dedup!)
                for _ in range(2):
                    import_user_data(
                        zip_path,
                        mode="merge",
                        config_path=dst_cfg_path,
                        db=dst_db,
                        price_book_path=dst_prices_path,
                        shout_alerts_path=dst_shouts_path,
                        gersang_dict_path=dst_dict_path,
                    )

                merged_cfg = load_app_config(dst_cfg_path)
                self.assertEqual(merged_cfg.db_path, str(dst / "dst.db"))  # Active db_path preserved!
                self.assertEqual(merged_cfg.overlay.pinned_unit_name, "증장천왕")
                self.assertEqual(merged_cfg.overlay.mini_width, 430)
                self.assertIn("existing_client", merged_cfg.launcher.saved_window_positions)
                self.assertIn("client1", merged_cfg.launcher.saved_window_positions)

                # Both existing + imported sessions exist, with zero duplicates
                all_sessions = dst_db.export_hunting_sessions()
                self.assertEqual(len(all_sessions), 2)
                self.assertEqual(len(dst_db.export_market_logs()), 1)

                dst_book.load()
                self.assertEqual(dst_book.resolve_name(8801), "봉인의돌")
                self.assertEqual(dst_book.resolve_name(9999), "기존아이템")

                dst_shouts.load()
                self.assertEqual(set(dst_shouts.keywords), {"기존키워드", "봉인의돌"})
                self.assertEqual(dst_shouts.exclude_keywords, ["사기"])

                merged_dict = load_gersang_dict(dst_dict_path)
                self.assertEqual(merged_dict["maps"].get("100"), "한양")
                self.assertEqual(merged_dict["maps"].get("302"), "원망의성")

                # 2) OVERWRITE import replaces existing records cleanly
                import_user_data(
                    zip_path,
                    mode="overwrite",
                    config_path=dst_cfg_path,
                    db=dst_db,
                    price_book_path=dst_prices_path,
                    shout_alerts_path=dst_shouts_path,
                    gersang_dict_path=dst_dict_path,
                )
                self.assertEqual(len(dst_db.export_hunting_sessions()), 1)
                self.assertEqual(dst_db.export_hunting_sessions()[0]["hunting_ground"], "화룡의 둥지")
                dst_book.load()
                self.assertEqual(dst_book.resolve_name(8801), "봉인의돌")
                self.assertIsNone(dst_book.get_override(9999))
                dst_shouts.load()
                self.assertEqual(dst_shouts.keywords, ["봉인의돌"])
                over_dict = load_gersang_dict(dst_dict_path)
                self.assertNotIn("100", over_dict["maps"])
                self.assertEqual(over_dict["maps"].get("302"), "원망의성")
            finally:
                dst_db.close()

    def test_invalid_archive_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "not_a_backup.zip"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("hello.txt", "world")
            with self.assertRaises(ValueError):
                inspect_backup_archive(bad)

            not_zip = Path(tmpdir) / "plain.txt"
            not_zip.write_text("hello", encoding="utf-8")
            with self.assertRaises(ValueError):
                inspect_backup_archive(not_zip)

    def test_overlay_and_settings_export_import_offscreen(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from ui.overlay import OverlayWindow
        from ui.settings_dialog import SettingsDialog

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cfg_path = root / "cfg.json"
            cfg = AppConfig(db_path=str(root / "ov.db"))
            cfg.overlay.pinned_unit_name = "증장천왕"
            save_app_config(cfg, cfg_path)

            window = OverlayWindow(config=cfg, config_path=cfg_path)
            try:
                window._db.save_hunting_session(
                    started_at=100.0,
                    ended_at=700.0,
                    hunting_ground="백호림",
                    elapsed_sec=600.0,
                    battle_count=20,
                    kill_count=100,
                    total_exp=10_000_000,
                    exp_per_hour=60_000_000.0,
                    total_gold=500_000,
                    total_drop_value=1_500_000,
                    total_revenue=2_000_000,
                    revenue_per_hour=12_000_000.0,
                    session_date="2026-12-08",
                    session_uid="ov-uid-1",
                )
                zip_out = root / "ov_backup.zip"
                summary = window.export_user_data_to_path(zip_out)
                self.assertEqual(summary.hunting_sessions, 1)

                # Clear DB & change pinned unit, then import back and verify live reload
                window._db.clear_hunting_sessions()
                window.set_pinned_unit_name("샤빠", save=True)
                self.assertEqual(window._config.overlay.pinned_unit_name, "샤빠")

                imp = window.import_user_data_from_path(zip_out, mode="merge")
                app.processEvents()
                self.assertEqual(imp.hunting_sessions, 1)
                self.assertEqual(window._config.overlay.pinned_unit_name, "증장천왕")
                self.assertEqual(len(window._db.export_hunting_sessions()), 1)

                # SettingsDialog exposes Export / Import buttons cleanly
                called: list[str] = []
                dlg = SettingsDialog(
                    window._config,
                    available_units=["증장천왕"],
                    on_export_data=lambda: called.append("export"),
                    on_import_data=lambda: (called.append("import"), window._config)[1],
                    parent=window,
                )
                dlg.btn_export_data.click()
                dlg.btn_import_data.click()
                self.assertEqual(called, ["export", "import"])
                dlg.close()
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
