"""Step 3 & 4 verification tests: Config, SQLite DB, Analytics, Process Detector, and PyQt6 Overlay."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from core.analytics import SessionAnalytics
from core.config import AppConfig, load_app_config, save_app_config
from core.events import CombatEvent, DropEvent, MarketEvent
from core.process_detector import list_network_processes
from storage.db import DatabaseManager


class TestConfigAndStorage(unittest.TestCase):
    def test_config_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            cfg = AppConfig()
            cfg.capture.target_ip = "203.0.113.10"
            cfg.capture.target_port = 10000
            cfg.capture.target_process = "Gersang.exe"
            cfg.capture.parser = "mock"
            cfg.overlay.opacity = 0.78
            save_app_config(cfg, cfg_path)

            loaded = load_app_config(cfg_path)
            self.assertEqual(loaded.capture.target_ip, "203.0.113.10")
            self.assertEqual(loaded.capture.target_port, 10000)
            self.assertEqual(loaded.capture.target_process, "Gersang.exe")
            self.assertEqual(loaded.capture.parser, "mock")
            self.assertAlmostEqual(loaded.overlay.opacity, 0.78, places=2)

    def test_sqlite_persistence_and_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            with DatabaseManager(db_path) as db:
                events = [
                    CombatEvent(
                        timestamp=100.0,
                        opcode=0x0101,
                        damage=50000,
                        exp_gained=120000,
                        gold_gained=30000,
                        is_critical=True,
                        source_name="각성궁기",
                        target_name="염라대왕",
                        skill_name="천벌화시",
                    ),
                    DropEvent(
                        timestamp=101.0,
                        opcode=0x0201,
                        item_id=50012,
                        item_name="봉인의돌",
                        quantity=2,
                        unit_value=18_500_000,
                        monster_name="염라대왕",
                        rarity="rare",
                    ),
                    MarketEvent(
                        timestamp=102.0,
                        opcode=0x0301,
                        item_id=50012,
                        item_name="봉인의돌",
                        unit_price=18_000_000,
                        quantity=1,
                        seller_name="상인A",
                        market_action="listing",
                        server_name="백호",
                    ),
                    MarketEvent(
                        timestamp=105.0,
                        opcode=0x0301,
                        item_id=50012,
                        item_name="봉인의돌",
                        unit_price=19_000_000,
                        quantity=3,
                        seller_name="상인B",
                        market_action="sold",
                        server_name="백호",
                    ),
                ]
                saved = db.save_events_batch(events)
                self.assertEqual(saved, 4)

                combat_sum = db.get_combat_summary()
                self.assertEqual(combat_sum["hits"], 1)
                self.assertEqual(combat_sum["total_damage"], 50000)

                drop_sum = db.get_drop_summary()
                self.assertEqual(len(drop_sum), 1)
                self.assertEqual(drop_sum[0]["total_qty"], 2)
                self.assertEqual(drop_sum[0]["total_value"], 37_000_000)

                price_stats = db.get_item_price_stats("봉인의돌")
                self.assertIsNotNone(price_stats)
                assert price_stats is not None
                self.assertEqual(price_stats["min_price"], 18_000_000)
                self.assertEqual(price_stats["max_price"], 19_000_000)
                self.assertEqual(price_stats["latest_price"], 19_000_000)


class TestAnalyticsAndProcessDetector(unittest.TestCase):
    def test_analytics_metrics(self) -> None:
        analytics = SessionAnalytics()
        analytics.ingest(
            CombatEvent(
                timestamp=10.0,
                opcode=0x0101,
                damage=100_000,
                exp_gained=50_000,
                gold_gained=10_000,
                is_critical=True,
            )
        )
        analytics.ingest(
            DropEvent(
                timestamp=11.0,
                opcode=0x0201,
                item_id=1,
                item_name="봉인의돌",
                quantity=1,
                unit_value=10_000_000,
                rarity="rare",
            )
        )
        analytics.ingest(
            MarketEvent(
                timestamp=12.0,
                opcode=0x0301,
                item_id=1,
                item_name="봉인의돌",
                unit_price=10_000_000,
            )
        )
        analytics.ingest(
            MarketEvent(
                timestamp=13.0,
                opcode=0x0301,
                item_id=1,
                item_name="봉인의돌",
                unit_price=11_000_000,
            )
        )

        snap = analytics.snapshot()
        self.assertEqual(snap.total_damage, 100_000)
        self.assertEqual(snap.total_revenue, 10_010_000)
        self.assertEqual(len(snap.drops), 1)
        self.assertEqual(len(snap.market_items), 1)
        self.assertEqual(snap.market_items[0].price_delta, 1_000_000)
        self.assertAlmostEqual(snap.market_items[0].price_delta_pct, 10.0, places=1)

    def test_list_network_processes_runs(self) -> None:
        conns = list_network_processes(include_loopback=True)
        self.assertIsInstance(conns, list)


class TestPyQt6OverlayIntegration(unittest.TestCase):
    def test_overlay_mock_demo_signal_slot_pipeline(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

        from PyQt6.QtWidgets import QApplication
        from ui.overlay import OverlayWindow
        from ui.settings_dialog import SettingsDialog

        app = QApplication.instance() or QApplication([])

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            cfg = AppConfig(db_path=str(Path(tmpdir) / "overlay.db"))
            window = OverlayWindow(config=cfg, config_path=cfg_path)
            try:
                # Verify streamlined user UI: 6 user tabs, no raw packet monitor tab
                self.assertEqual(window._tabs.count(), 6)
                tab_titles = [window._tabs.tabText(i) for i in range(window._tabs.count())]
                self.assertEqual(
                    tab_titles,
                    ["사냥 / 수익", "사통팔달", "시세 트래커", "저잣거리", "사냥 기록", "접속 · 패치"],
                )

                # Verify default Gersang auto-detect config fallback works cleanly
                window._config.capture.target_ip = "211.233.83.98"
                window._config.capture.parser = "none"
                window._config.reassembler.mode = "passthrough"
                self.assertTrue(window._detect_and_prepare_gersang_config())
                self.assertEqual(window._config.capture.parser, "gersang")
                self.assertEqual(window._config.reassembler.mode, "length")
                self.assertIsNone(window._config.capture.target_port)

                # Verify streamlined SettingsDialog instantiates cleanly
                dlg = SettingsDialog(window._config, parent=window)
                dlg.close()

                window._toggle_mock_demo()

                # Pump Qt event loop until background worker emits frames/events
                deadline = time.time() + 3.0
                while time.time() < deadline and len(window._captured_records) < 2:
                    app.processEvents()
                    time.sleep(0.05)

                window._refresh_analytics_views()
                app.processEvents()

                # Background packet buffer stays populated for 1-click "패킷 저장"
                self.assertGreaterEqual(len(window._captured_records), 1)
                self.assertGreater(window._analytics.snapshot().total_damage, 0)
                self.assertGreaterEqual(window._unit_exp_table.rowCount(), 1)
            finally:
                window.close()
                app.processEvents()


if __name__ == "__main__":
    unittest.main()
