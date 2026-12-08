"""Tests for QoL automation: AFK pause, auto-start, satiety, field map HUD, calendar DB, exclude shouts, & Mini HUD."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from core.analytics import SessionAnalytics
from core.capture import CapturedPacket
from core.config import AppConfig
from core.events import (
    BattleStateEvent,
    BazaarEvent,
    ChatEvent,
    CombatEvent,
    FieldMapEvent,
    SatietyEvent,
)
from core.mouse_clip import ForegroundWindowInfo, MouseClipManager, ScreenRect
from core.parser import GersangParser
from core.reassembler import TcpStreamReassembler
from core.shout_alerts import ShoutAlertManager
from storage.db import DatabaseManager


class _FakeWindowInfoBackend:
    def __init__(self) -> None:
        self.info: ForegroundWindowInfo | None = None
        self.clips: list[ScreenRect | None] = []

    def get_foreground_window_info(self) -> ForegroundWindowInfo | None:
        return self.info

    def get_foreground_process_and_rect(self) -> tuple[str, ScreenRect] | None:
        if self.info is None or self.info.rect is None:
            return None
        return self.info.process_name, self.info.rect

    def clip_cursor(self, rect: ScreenRect | None) -> bool:
        self.clips.append(rect)
        return True


class TestQolAutomation(unittest.TestCase):
    def test_auto_start_and_afk_pause_resume_excludes_idle_time(self) -> None:
        analytics = SessionAnalytics(
            start_measuring=False,
            auto_start_on_battle=True,
            afk_timeout_sec=180.0,
        )
        self.assertFalse(analytics.is_measuring)

        # Battle starts at t=1000 -> auto-starts hunting!
        analytics.ingest(BattleStateEvent(timestamp=1000.0, opcode=0x044E, in_battle=True))
        self.assertTrue(analytics.is_measuring)
        self.assertFalse(analytics.is_afk_paused)

        # Battle ends at t=1060 with +100,000 EXP
        analytics.ingest(
            CombatEvent(
                timestamp=1060.0,
                opcode=0x0FA4,
                exp_gained=100_000,
                source_name="[00] 샤빠",
                skill_name="전투경험치(슬롯0)",
            )
        )
        analytics.ingest(BattleStateEvent(timestamp=1060.0, opcode=0x0FA4, in_battle=False))

        # Check AFK after 60s idle (t=1120) -> still active
        self.assertFalse(analytics.check_afk(now=1120.0))
        self.assertFalse(analytics.is_afk_paused)

        # Check AFK after 185s idle (t=1245) -> auto-pauses and excludes the 185s idle period!
        self.assertTrue(analytics.check_afk(now=1245.0))
        self.assertTrue(analytics.is_afk_paused)
        snap = analytics.snapshot(now=1500.0)
        self.assertAlmostEqual(snap.elapsed_sec, 60.0, places=1)

        # Next battle enters at t=2000 -> automatically resumes from 60.0s!
        analytics.ingest(BattleStateEvent(timestamp=2000.0, opcode=0x044E, in_battle=True))
        self.assertFalse(analytics.is_afk_paused)
        snap2 = analytics.snapshot(now=2030.0)
        self.assertAlmostEqual(snap2.elapsed_sec, 90.0, places=1)

    def test_shout_exclude_keywords(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = ShoutAlertManager(Path(tmpdir) / "shout_alerts.json")
            self.assertTrue(mgr.add_keyword("종리권"))
            self.assertTrue(mgr.add_exclude_keyword("삽니다"))
            self.assertEqual(mgr.exclude_keywords, ["삽니다"])

            # Matching keyword + excluded word -> filtered out (None)
            buy_shout = ChatEvent(
                timestamp=10.0,
                opcode=0x1F82,
                channel="shout",
                sender_name="구매자",
                message="종리권 삽니다 귓주세요",
            )
            self.assertIsNone(mgr.evaluate(buy_shout, now=10.0))

            # Matching keyword without excluded word -> triggers alert
            sell_shout = ChatEvent(
                timestamp=11.0,
                opcode=0x1F82,
                channel="shout",
                sender_name="판매자",
                message="종리권 팝니다 2억",
            )
            match = mgr.evaluate(sell_shout, now=11.0)
            self.assertIsNotNone(match)
            assert match is not None
            self.assertEqual(match.matched_keywords, ("종리권",))

            # Reload from disk verifies persistence of exclude_keywords
            mgr2 = ShoutAlertManager(Path(tmpdir) / "shout_alerts.json")
            self.assertEqual(mgr2.exclude_keywords, ["삽니다"])

    def test_hunting_session_calendar_and_ground_comparison_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "history.db")
            try:
                sid1 = db.save_hunting_session(
                    started_at=1000.0,
                    ended_at=4600.0,
                    hunting_ground="화룡의 둥지",
                    elapsed_sec=3600.0,
                    battle_count=120,
                    kill_count=600,
                    total_exp=100_000_000,
                    exp_per_hour=100_000_000.0,
                    total_gold=5_000_000,
                    total_drop_value=45_000_000,
                    total_revenue=50_000_000,
                    revenue_per_hour=50_000_000.0,
                    unit_exp=[{"unit_name": "[00] 샤빠", "total_exp": 100_000_000}],
                    drops=[{"item_name": "봉인의돌", "count": 2, "total_value": 45_000_000}],
                    session_date="2026-12-06",
                )
                sid2 = db.save_hunting_session(
                    started_at=5000.0,
                    ended_at=6800.0,
                    hunting_ground="얼음성",
                    elapsed_sec=1800.0,
                    battle_count=60,
                    kill_count=300,
                    total_exp=40_000_000,
                    exp_per_hour=80_000_000.0,
                    total_gold=2_000_000,
                    total_drop_value=38_000_000,
                    total_revenue=40_000_000,
                    revenue_per_hour=80_000_000.0,
                    session_date="2026-12-07",
                )
                self.assertGreater(sid1, 0)
                self.assertGreater(sid2, 0)

                dates = db.get_session_dates_in_month(2026, 12)
                self.assertEqual(dates, {"2026-12-06", "2026-12-07"})

                day_rows = db.get_sessions_by_date("2026-12-06")
                self.assertEqual(len(day_rows), 1)
                self.assertEqual(day_rows[0]["hunting_ground"], "화룡의 둥지")
                self.assertEqual(day_rows[0]["drops"][0]["item_name"], "봉인의돌")

                cmp_rows = db.get_hunting_ground_comparison()
                self.assertEqual(len(cmp_rows), 2)
                # 얼음성 has higher revenue/h (80M/h vs 50M/h), so it ranks first
                self.assertEqual(cmp_rows[0]["hunting_ground"], "얼음성")
                self.assertAlmostEqual(cmp_rows[0]["avg_revenue_per_hour"], 80_000_000.0, places=0)

                self.assertTrue(db.update_hunting_session_ground(sid1, "화룡의 둥지 2층"))
                self.assertEqual(db.get_sessions_by_date("2026-12-06")[0]["hunting_ground"], "화룡의 둥지 2층")
                self.assertTrue(db.delete_hunting_session(sid2))
                self.assertEqual(db.get_session_dates_in_month(2026, 12), {"2026-12-06"})
            finally:
                db.close()

    def test_mouse_clip_window_title_fallback_and_focus_helper(self) -> None:
        backend = _FakeWindowInfoBackend()
        rect = ScreenRect(50, 50, 1074, 818)
        # Even if process name is unusual (e.g. GerTest.exe or launcher), title "천하제일상 거상" matches!
        backend.info = ForegroundWindowInfo(
            pid=999999,
            process_name="GerTest.exe",
            window_title="천하제일상 거상",
            rect=rect,
        )
        mgr = MouseClipManager(target_process="Gersang.exe", enabled=True, backend=backend)
        self.assertTrue(mgr.is_game_or_self_foreground())
        self.assertTrue(mgr.set_in_battle(True))
        self.assertTrue(mgr.is_clipped)

        backend.info = ForegroundWindowInfo(
            pid=888888,
            process_name="chrome.exe",
            window_title="YouTube - Google Chrome",
            rect=ScreenRect(0, 0, 1920, 1080),
        )
        self.assertFalse(mgr.is_game_or_self_foreground())
        self.assertFalse(mgr.sync())
        self.assertFalse(mgr.is_clipped)

    def test_real_dump_satiety_and_field_map_census(self) -> None:
        dump_path = Path("captures/packet_dump_20261206_181520.jsonl")
        if not dump_path.exists():
            self.skipTest("실제 덤프 파일이 없어 건너뜁니다.")

        recs = [json.loads(l) for l in dump_path.read_text("utf-8").splitlines() if l.strip()]
        parser = GersangParser()
        reasm = TcpStreamReassembler(framer=parser.preferred_framer(), server_ip="211.233.83.98")

        satiety_vals: list[int] = []
        last_map: FieldMapEvent | None = None
        for r in recs:
            if r.get("kind") != "frame":
                continue
            pkt = CapturedPacket(
                timestamp=r["timestamp"],
                protocol="TCP",
                src_ip=r["src_ip"],
                src_port=r["src_port"],
                dst_ip=r["dst_ip"],
                dst_port=r["dst_port"],
                payload=bytes.fromhex(r["hex"]),
            )
            for frame in reasm.feed(pkt):
                for ev in parser.parse(frame):
                    if isinstance(ev, SatietyEvent):
                        satiety_vals.append(ev.satiety)
                    elif isinstance(ev, FieldMapEvent):
                        last_map = ev

        # Satiety events decoded cleanly from 0x1772 & 0x0FA4 (2465 -> 2158 -> 1851)
        self.assertIn(2465, satiety_vals)
        self.assertIn(2158, satiety_vals)
        self.assertIn(1851, satiety_vals)

        # Field map census decoded live map_id=302 with players and monsters!
        self.assertIsNotNone(last_map)
        assert last_map is not None
        self.assertEqual(last_map.map_id, 302)
        self.assertGreater(last_map.player_count, 5)
        self.assertGreaterEqual(last_map.total_monsters, 5)
        self.assertGreaterEqual(len(last_map.monster_counts), 2)

    def test_overlay_mini_hud_and_whisper_copy_offscreen(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from ui.overlay import OverlayWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = AppConfig(db_path=str(Path(tmpdir) / "ov.db"))
            window = OverlayWindow(config=cfg, config_path=Path(tmpdir) / "cfg.json")
            try:
                # Toggle Mini HUD ON & OFF cleanly
                window.set_mini_hud_mode(True)
                app.processEvents()
                self.assertTrue(window._mini_hud_mode)
                self.assertFalse(window._mini_hud_bar.isHidden())
                self.assertTrue(window._tabs.isHidden())

                # Verify customizable Mini HUD fields dynamically control displayed chips & summary
                window._config.overlay.mini_hud_fields = ["pinned_unit", "total_exp", "total_revenue", "satiety"]
                window.set_pinned_unit_name("증장천왕", save=False)
                window._analytics.start_hunting()
                window._sync_hunt_buttons()
                self.assertEqual(window._btn_mini_hunt_toggle.text(), "⏸")
                self.assertTrue(window._btn_mini_hunt_stop.isEnabled())

                # Before combat, pinned mercenary still displays cleanly with +0
                window._refresh_analytics_views()
                self.assertIn("★ 증장천왕 +0", window._mini_summary_label.text())
                self.assertFalse(window._lbl_pinned_unit_banner.isHidden())

                window._analytics.ingest(
                    CombatEvent(
                        timestamp=100.0,
                        opcode=0x0FA4,
                        exp_gained=112_000_000,
                        source_name="[01] 증장천왕 (Lv.258)",
                        skill_name="용병경험치(슬롯1)",
                    )
                )
                window._analytics.ingest(
                    CombatEvent(
                        timestamp=100.0,
                        opcode=0x0FA4,
                        exp_gained=50_000_000,
                        source_name="[00] 샤빠 (Lv.250)",
                        skill_name="전투경험치(슬롯0)",
                    )
                )
                window._analytics.ingest(SatietyEvent(timestamp=100.0, opcode=0x1772, satiety=2465))
                window._refresh_analytics_views()
                mini_txt = window._mini_summary_label.text()
                self.assertIn("★ 증장천왕 +1.12억", mini_txt)
                self.assertIn("총 +1.62억 EXP", mini_txt)
                self.assertIn("수익 0 냥", mini_txt)
                self.assertIn("포만감 2,465", mini_txt)
                self.assertNotIn("EXP/h", mini_txt)
                self.assertNotIn("⏱", mini_txt)

                # Visible pill chips match the 4 selected fields
                visible_chips = [lbl.text() for lbl in window._mini_chip_labels if not lbl.isHidden()]
                self.assertEqual(len(visible_chips), 4)
                self.assertEqual(visible_chips[0], "★ 증장천왕 +1.12억")

                # Pinned banner in Hunting tab displays 증장천왕 cumulative EXP
                self.assertIn("★ 증장천왕 누적 EXP: +1.12억", window._lbl_pinned_unit_banner.text())

                # Double-clicking another mercenary row switches pinned target & persists config
                target_row = -1
                for r in range(window._unit_exp_table.rowCount()):
                    if "샤빠" in window._unit_exp_table.item(r, 0).text():
                        target_row = r
                        break
                self.assertGreaterEqual(target_row, 0)
                window._on_unit_row_double_clicked(target_row, 0)
                self.assertEqual(window._config.overlay.pinned_unit_name, "샤빠")
                self.assertIn("★ 샤빠 +5,000만", window._mini_summary_label.text())

                window.set_mini_hud_mode(False)
                app.processEvents()
                self.assertFalse(window._mini_hud_mode)
                self.assertTrue(window._mini_hud_bar.isHidden())
                self.assertFalse(window._tabs.isHidden())

                # Verify SettingsDialog renders with dark theme & saves pinned_unit_name + presets
                from ui.settings_dialog import SettingsDialog

                dlg = SettingsDialog(
                    window._config,
                    available_units=["증장천왕", "샤빠"],
                    parent=window,
                )
                self.assertIn("#0F172A", dlg.styleSheet())
                dlg.pinned_unit_combo.setCurrentText("증장천왕")
                dlg._set_mini_fields(["elapsed", "pinned_unit", "exp_per_hour", "total_revenue"])
                dlg._on_save()
                self.assertEqual(dlg.updated_config.overlay.pinned_unit_name, "증장천왕")
                self.assertEqual(
                    dlg.updated_config.overlay.mini_hud_fields,
                    ["elapsed", "pinned_unit", "exp_per_hour", "total_revenue"],
                )
                dlg.close()

                # Feed a shout and verify "/to 닉네임 " copy format
                window._shout_alerts.add_keyword("봉인의돌")
                window._handle_shout_event_ui(
                    ChatEvent(
                        timestamp=100.0,
                        opcode=0x1F82,
                        channel="shout",
                        sender_name="상단장",
                        message="봉인의돌 팝니다",
                    )
                )
                window._shout_table.selectRow(0)
                window._copy_selected_shout_nick()
                self.assertEqual(QApplication.clipboard().text(), "/to 상단장 ")
            finally:
                window.close()
                app.processEvents()

    def test_real_bazaar_dump_0x0407_and_ui_filter(self) -> None:
        dump_path = Path("captures/packet_dump_20261207_095119.jsonl")
        if not dump_path.exists():
            self.skipTest("저잣거리 실제 덤프 파일이 없어 건너뜁니다.")

        from core.analyzer import load_records_jsonl
        from core.reassembler import ReassembledFrame, StreamKey

        recs = load_records_jsonl(dump_path)
        parser = GersangParser()

        last_bazaar: BazaarEvent | None = None
        last_map: FieldMapEvent | None = None
        for r in recs:
            sk = StreamKey(r.src_ip, r.src_port, r.dst_ip, r.dst_port)
            frame = ReassembledFrame(
                timestamp=r.timestamp,
                protocol=r.protocol,
                stream_key=sk,
                direction=r.direction,
                payload=r.payload,
            )
            for ev in parser.parse(frame):
                if isinstance(ev, BazaarEvent):
                    last_bazaar = ev
                elif isinstance(ev, FieldMapEvent):
                    last_map = ev

        self.assertIsNotNone(last_bazaar)
        self.assertIsNotNone(last_map)
        assert last_bazaar is not None and last_map is not None

        self.assertEqual(last_bazaar.map_id, 2)
        self.assertEqual(len(last_bazaar.stalls), 29)
        buy_stalls = [s for s in last_bazaar.stalls if s.shop_type == "buy"]
        sell_stalls = [s for s in last_bazaar.stalls if s.shop_type == "sell"]
        self.assertEqual(len(buy_stalls), 12)
        self.assertEqual(len(sell_stalls), 17)

        # Verify 0x03FD nickname enrichment on stall 0x00A3
        stall_a3 = next((s for s in last_bazaar.stalls if s.entity_id == 0x00A3), None)
        self.assertIsNotNone(stall_a3)
        assert stall_a3 is not None
        self.assertEqual(stall_a3.seller_name, "리안메이주")

        # Verify mercenary stall levels decoded (200, 201, 250)
        merc_levels = {
            item.level
            for s in last_bazaar.stalls
            for item in s.items
            if item.kind == "merc"
        }
        self.assertTrue({200, 201, 250}.issubset(merc_levels))

        # Verify OverlayWindow renders the bazaar table & type filter cleanly
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from ui.overlay import OverlayWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = AppConfig(db_path=str(Path(tmpdir) / "bz.db"))
            window = OverlayWindow(config=cfg, config_path=Path(tmpdir) / "cfg.json")
            try:
                window._analytics.ingest(last_map)
                window._analytics.ingest(last_bazaar)
                window._refresh_analytics_views()
                app.processEvents()

                total_rows = window._bazaar_table.rowCount()
                self.assertGreater(total_rows, 50)
                self.assertIn("좌판 29개", window._lbl_map_hud.text())

                # Filter to "구매" only -> fewer rows than total
                window._bazaar_type_combo.setCurrentIndex(2)
                window._refresh_analytics_views()
                app.processEvents()
                buy_rows = window._bazaar_table.rowCount()
                self.assertGreater(buy_rows, 0)
                self.assertLess(buy_rows, total_rows)
            finally:
                window.close()
                app.processEvents()

    def test_real_shop_sell_dump_105841_auto_learns_shop_prices(self) -> None:
        dump_path = Path("captures/packet_dump_20261207_105841.jsonl")
        if not dump_path.exists():
            self.skipTest("상점 판매 실제 덤프 파일이 없어 건너뜁니다.")

        from core.analyzer import load_records_jsonl
        from core.events import MarketEvent
        from core.item_pricing import ItemPriceBook
        from core.reassembler import ReassembledFrame, StreamKey

        recs = load_records_jsonl(dump_path)
        with tempfile.TemporaryDirectory() as tmpdir:
            book = ItemPriceBook(path=Path(tmpdir) / "learned_prices.json")
            parser = GersangParser(price_book=book)

            learned_events: list[MarketEvent] = []
            for r in recs:
                sk = StreamKey(r.src_ip, r.src_port, r.dst_ip, r.dst_port)
                frame = ReassembledFrame(
                    timestamp=r.timestamp,
                    protocol=r.protocol,
                    stream_key=sk,
                    direction=r.direction,
                    payload=r.payload,
                )
                for ev in parser.parse(frame):
                    if isinstance(ev, MarketEvent) and ev.server_name == "상재학습":
                        learned_events.append(ev)

            # All 4 sold loot items must be auto-learned to the exact single nyang!
            self.assertEqual(len(learned_events), 4)
            self.assertEqual(book.resolve_price(7074), (600_000, "상재가"))
            self.assertEqual(book.resolve_price(7078), (360_000, "상재가"))
            self.assertEqual(book.resolve_price(7077), (360_000, "상재가"))
            self.assertEqual(book.resolve_price(7076), (439_999, "상재가"))

    def test_db_upsert_and_legacy_duplicate_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "dedup.db")
            try:
                # 1) Same session_uid saved multiple times updates in-place (UPSERT, never duplicates)
                id1 = db.save_hunting_session(
                    started_at=1000.0,
                    ended_at=1600.0,
                    hunting_ground="원망의성",
                    elapsed_sec=600.0,
                    battle_count=20,
                    kill_count=100,
                    total_exp=100_000_000,
                    exp_per_hour=600_000_000.0,
                    total_gold=0,
                    total_drop_value=10_000_000,
                    total_revenue=10_000_000,
                    revenue_per_hour=60_000_000.0,
                    session_date="2026-12-07",
                    session_uid="uid_session_alpha",
                )
                id2 = db.save_hunting_session(
                    started_at=1000.0,
                    ended_at=1620.0,
                    hunting_ground="원망의성",
                    elapsed_sec=600.0,
                    battle_count=20,
                    kill_count=100,
                    total_exp=100_000_000,
                    exp_per_hour=600_000_000.0,
                    total_gold=0,
                    total_drop_value=15_000_000,
                    total_revenue=15_000_000,
                    revenue_per_hour=90_000_000.0,
                    session_date="2026-12-07",
                    session_uid="uid_session_alpha",
                )
                self.assertEqual(id1, id2)
                rows = db.get_sessions_by_date("2026-12-07")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["total_revenue"], 15_000_000)

                # 2) Legacy cumulative duplicate rows (identical started_at, empty session_uid)
                db.save_hunting_session(
                    started_at=1796611059.23,
                    ended_at=1796611629.97,
                    hunting_ground="원망의성",
                    elapsed_sec=570.7,
                    battle_count=24,
                    kill_count=120,
                    total_exp=1_392_801_840,
                    exp_per_hour=8_785_000_000.0,
                    total_gold=0,
                    total_drop_value=11_499_990,
                    total_revenue=11_499_990,
                    revenue_per_hour=72_540_000.0,
                    session_date="2026-12-07",
                )
                db.save_hunting_session(
                    started_at=1796611059.23,
                    ended_at=1796611682.49,
                    hunting_ground="원망의성",
                    elapsed_sec=605.0,
                    battle_count=26,
                    kill_count=130,
                    total_exp=1_502_041_200,
                    exp_per_hour=8_937_000_000.0,
                    total_gold=0,
                    total_drop_value=13_433_320,
                    total_revenue=13_433_320,
                    revenue_per_hour=79_933_000.0,
                    session_date="2026-12-07",
                )
                self.assertEqual(len(db.get_sessions_by_date("2026-12-07")), 3)

                removed = db.deduplicate_hunting_sessions()
                self.assertEqual(removed, 1)
                after = db.get_sessions_by_date("2026-12-07")
                self.assertEqual(len(after), 2)
                # Retained the fuller 605.0s / 26-battle snapshot and the separate alpha session
                kept_battles = sorted(r["battle_count"] for r in after)
                self.assertEqual(kept_battles, [20, 26])
            finally:
                db.close()

    def test_hunting_session_lifecycle_no_duplicate_saves_and_pause_resume(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from core.events import DropEvent
        from ui.overlay import OverlayWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "lifecycle.db"
            cfg = AppConfig(db_path=str(db_path))
            cfg.overlay.auto_start_hunting = True
            window = OverlayWindow(config=cfg, config_path=Path(tmpdir) / "cfg.json")
            try:
                # Session #1 starts at t=1000
                window._analytics.start_hunting(now=1000.0)
                uid1 = window._analytics.session_uid
                self.assertEqual(window._analytics.session_state, "running")

                window._analytics.ingest(
                    CombatEvent(
                        timestamp=1060.0,
                        opcode=0x0FA4,
                        exp_gained=100_000_000,
                        source_name="[01] 증장천왕 (Lv.258)",
                        skill_name="전투경험치(슬롯1)",
                    )
                )
                window._analytics.ingest(
                    DropEvent(
                        timestamp=1060.0,
                        opcode=0x2777,
                        item_id=7077,
                        item_name="부서진 팔찌",
                        quantity=2,
                        unit_value=390_000,
                    ),
                    price_source="상재가",
                )

                # Pause manually at t=1060 -> MUST NOT save to DB, and battle event MUST NOT resume manual pause
                window._analytics.pause_hunting(now=1060.0)
                window._sync_hunt_buttons()
                self.assertEqual(window._analytics.session_state, "paused")
                self.assertEqual(window._btn_hunt_start.text(), "▶ 이어하기")
                self.assertEqual(len(window._db.get_recent_sessions()), 0)

                window._analytics.ingest(BattleStateEvent(timestamp=1100.0, opcode=0x044E, in_battle=True))
                self.assertEqual(window._analytics.session_state, "paused")

                # Resume SAME session at t=1200 -> keeps uid1 & accumulates cleanly
                started_new = window._analytics.start_hunting(now=1200.0)
                self.assertFalse(started_new)
                self.assertEqual(window._analytics.session_uid, uid1)
                window._analytics.ingest(
                    CombatEvent(
                        timestamp=1260.0,
                        opcode=0x0FA4,
                        exp_gained=50_000_000,
                        source_name="[01] 증장천왕 (Lv.258)",
                        skill_name="전투경험치(슬롯1)",
                    )
                )

                # Pressing Finish/Save 5 times in a row -> saves EXACTLY ONCE!
                window._analytics._accumulated_sec = 120.0
                for _ in range(5):
                    window._on_hunt_stop()

                self.assertEqual(window._analytics.session_state, "finished")
                self.assertFalse(window._btn_hunt_stop.isEnabled())
                self.assertFalse(window._btn_mini_hunt_stop.isEnabled())
                self.assertEqual(window._btn_hunt_start.text(), "▶ 새 사냥 시작")

                sessions = window._db.get_recent_sessions()
                self.assertEqual(len(sessions), 1)
                self.assertEqual(sessions[0]["total_exp"], 150_000_000)
                self.assertEqual(sessions[0]["total_revenue"], 780_000)

                # Repricing drop item AFTER finish updates that single row in-place (still 1 row!)
                window._analytics.reprice_item(7077, unit_price=1_000_000, price_source="육의전가")
                window._sync_finalized_session_after_reprice()
                sessions = window._db.get_recent_sessions()
                self.assertEqual(len(sessions), 1)
                self.assertEqual(sessions[0]["total_revenue"], 2_000_000)

                # Auto-starting on next battle after finish MUST reset old 150M EXP to 0 first!
                window._analytics.ingest(BattleStateEvent(timestamp=2000.0, opcode=0x044E, in_battle=True))
                window._on_event_received(BattleStateEvent(timestamp=2000.0, opcode=0x044E, in_battle=True))
                uid2 = window._analytics.session_uid
                self.assertNotEqual(uid2, uid1)
                self.assertEqual(window._analytics.snapshot().total_exp, 0)

                window._analytics.ingest(
                    CombatEvent(
                        timestamp=2060.0,
                        opcode=0x0FA4,
                        exp_gained=20_000_000,
                        source_name="[01] 증장천왕 (Lv.258)",
                        skill_name="전투경험치(슬롯1)",
                    )
                )
                window._analytics._accumulated_sec = 60.0
                window._on_hunt_stop()
                window._on_hunt_stop()

                sessions = window._db.get_recent_sessions()
                self.assertEqual(len(sessions), 2)
                exps = sorted(s["total_exp"] for s in sessions)
                self.assertEqual(exps, [20_000_000, 150_000_000])
            finally:
                # Closing after finished MUST NOT create a 3rd duplicate row!
                window.close()
                app.processEvents()

            verify_db = DatabaseManager(db_path)
            try:
                self.assertEqual(len(verify_db.get_recent_sessions()), 2)
            finally:
                verify_db.close()

    def test_four_tabs_shout_market_bazaar_history_ux(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtCore import QDate
        from PyQt6.QtWidgets import QApplication
        from core.events import BazaarStall, BazaarStallItem, MarketEvent
        from ui.overlay import OverlayWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = AppConfig(db_path=str(Path(tmpdir) / "tabs.db"))
            cfg.overlay.pinned_unit_name = "증장천왕"
            window = OverlayWindow(config=cfg, config_path=Path(tmpdir) / "cfg.json")
            try:
                # --- 1) 사통팔달: live '매칭만' re-filter + live search ---
                window._shout_alerts = ShoutAlertManager(path=Path(tmpdir) / "shouts.json")
                window._chk_shout_sound.setChecked(False)
                window._chk_shout_toast.setChecked(False)
                window._shout_alerts.add_keyword("봉인의돌")
                window._handle_shout_event_ui(
                    ChatEvent(timestamp=100.0, opcode=0x1F82, channel="shout", sender_name="판매자A", message="봉인의돌 팝니다")
                )
                window._handle_shout_event_ui(
                    ChatEvent(timestamp=101.0, opcode=0x1F82, channel="shout", sender_name="잡담유저", message="안녕하세요 반갑습니다")
                )
                self.assertEqual(window._shout_table.rowCount(), 2)

                # Toggle '매칭만' ON -> immediately filters existing rows to 1
                window._chk_shout_only_match.setChecked(True)
                self.assertEqual(window._shout_table.rowCount(), 1)
                self.assertEqual(window._shout_table.item(0, 1).text(), "판매자A")

                # Toggle '매칭만' OFF + trade filter 'sell' vs 'buy'
                window._chk_shout_only_match.setChecked(False)
                window._set_shout_trade_filter("sell")
                self.assertEqual(window._shout_table.rowCount(), 1)
                self.assertEqual(window._shout_table.item(0, 1).text(), "판매자A")
                window._set_shout_trade_filter("all")

                # Search '잡담' -> immediately filters to 잡담유저
                window._shout_search_edit.setText("잡담")
                self.assertEqual(window._shout_table.rowCount(), 1)
                self.assertEqual(window._shout_table.item(0, 1).text(), "잡담유저")

                # Direct 1-click chip delete removes keyword cleanly
                window._delete_shout_keyword_direct("봉인의돌")
                self.assertEqual(window._shout_alerts.keywords, [])

                window._clear_shout_feed()
                self.assertEqual(window._shout_table.rowCount(), 0)

                # --- 2) 시세 트래커: Korean labels + type filter + min-price lookup + clear ---
                window._analytics.start_hunting()
                window._analytics.ingest(
                    CombatEvent(timestamp=10.0, opcode=0x0FA4, exp_gained=5_000_000, source_name="[01] 증장천왕")
                )
                mkt_low = MarketEvent(timestamp=10.0, opcode=0x321F, item_id=7077, item_name="ITEM#7077", unit_price=460_000, market_action="listing")
                mkt_high = MarketEvent(timestamp=10.5, opcode=0x321F, item_id=7077, item_name="ITEM#7077", unit_price=520_000, market_action="listing")
                window._analytics.ingest(mkt_low)
                window._analytics.ingest(mkt_high)
                window._db.save_event(mkt_low)
                window._db.save_event(mkt_high)
                window._analytics.ingest(
                    MarketEvent(timestamp=11.0, opcode=0, item_id=7074, item_name="ITEM#7074", unit_price=650_000, market_action="shop")
                )
                window._refresh_analytics_views()
                # Double-click price lookup must pick Yuk-ui-jeon MIN price (460,000), not latest (520,000)!
                self.assertEqual(window._get_observed_min_market_price(7077), 460_000)
                self.assertEqual(window._db.get_min_price_by_item_id(7077), 460_000)
                self.assertEqual(window._market_table.rowCount(), 2)
                actions = {window._market_table.item(r, 4).text() for r in range(2)}
                self.assertEqual(actions, {"매물", "상재가"})

                # Filter to 상재가 only
                window._market_type_combo.setCurrentIndex(2)
                self.assertEqual(window._market_table.rowCount(), 1)
                self.assertEqual(window._market_table.item(0, 4).text(), "상재가")

                # Clear market preserves hunting EXP; DB min-price fallback still returns 460,000
                window._clear_market_tracker()
                self.assertEqual(window._market_table.rowCount(), 0)
                self.assertEqual(window._analytics.snapshot().total_exp, 5_000_000)
                self.assertEqual(window._get_observed_min_market_price(7077), 460_000)

                # --- 3) 저잣거리: Korean map name + item/merc filter + smart double-click + toast ---
                stall = BazaarStall(
                    entity_id=0x10,
                    shop_type="sell",
                    seller_name="판매왕",
                    pos_x=120,
                    pos_y=85,
                    items=(
                        BazaarStallItem(kind="item", slot=0, item_id=7077, item_name="ITEM#7077"),
                        BazaarStallItem(kind="merc", slot=1, item_id=0, item_name="증장천왕", level=250),
                    ),
                )
                window._analytics.ingest(BazaarEvent(timestamp=20.0, opcode=0x0407, map_id=2, stalls=(stall,)))
                window._refresh_analytics_views()
                self.assertIn("저잣거리", window._lbl_bazaar_summary.text())
                self.assertEqual(window._bazaar_table.rowCount(), 2)

                # Filter to 용병만 -> 1 row
                window._bazaar_kind_combo.setCurrentIndex(2)
                self.assertEqual(window._bazaar_table.rowCount(), 1)
                self.assertIn("용병 Lv.250", window._bazaar_table.item(0, 2).text())

                # Double-clicking mercenary row copies '/to 판매왕 ' and toast survives refresh!
                window._bazaar_table.selectRow(0)
                window._on_bazaar_cell_double_clicked(0, 1)
                self.assertEqual(QApplication.clipboard().text(), "/to 판매왕 ")
                window._refresh_analytics_views()
                self.assertIn("/to 판매왕 ", window._lbl_bazaar_summary.text())

                # --- 4) 사냥 기록: daily KPI summary + ★ pinned mercenary first in detail ---
                today_str = QDate.currentDate().toString("yyyy-MM-dd")
                window._db.save_hunting_session(
                    started_at=1000.0,
                    ended_at=2800.0,
                    hunting_ground="원망의성",
                    elapsed_sec=1800.0,
                    battle_count=60,
                    kill_count=300,
                    total_exp=300_000_000,
                    exp_per_hour=600_000_000.0,
                    total_gold=5_000_000,
                    total_drop_value=25_000_000,
                    total_revenue=30_000_000,
                    revenue_per_hour=60_000_000.0,
                    unit_exp=[
                        {"unit_name": "[00] 샤빠", "total_exp": 10_000_000},
                        {"unit_name": "[02] 맹획", "total_exp": 20_000_000},
                        {"unit_name": "[03] 코끼리", "total_exp": 15_000_000},
                        {"unit_name": "[04] 김유신", "total_exp": 12_000_000},
                        {"unit_name": "[05] 증장천왕 (Lv.258)", "total_exp": 243_000_000},
                    ],
                    drops=[{"item_name": "부서진 팔찌", "count": 10, "total_value": 3_900_000}],
                    session_date=today_str,
                )
                window._jump_calendar_today()
                self.assertIn("★ 증장천왕 +2.43억", window._lbl_daily_summary.text())
                self.assertIn("누적 수익 3,000만 냥", window._lbl_daily_summary.text())
                self.assertEqual(window._lbl_day_exp.text(), "+2.43억")
                self.assertEqual(window._lbl_day_rev.text(), "3,000만 냥")
                # Session table & ground table show ★ starred mercenary EXP & cumulative revenue (no /h)
                self.assertEqual(window._date_sessions_table.horizontalHeaderItem(3).text(), "★ 증장천왕 EXP")
                self.assertEqual(window._date_sessions_table.horizontalHeaderItem(4).text(), "누적 수익")
                self.assertEqual(window._date_sessions_table.item(0, 3).text(), "+2.43억")
                self.assertEqual(window._date_sessions_table.item(0, 4).text(), "3,000만 냥")

                self.assertEqual(window._ground_compare_table.columnCount(), 5)
                self.assertEqual(window._ground_compare_table.horizontalHeaderItem(3).text(), "★ 증장천왕 누적 EXP")
                self.assertEqual(window._ground_compare_table.horizontalHeaderItem(4).text(), "누적 수익")
                self.assertEqual(window._ground_compare_table.item(0, 3).text(), "+2.43억")
                self.assertEqual(window._ground_compare_table.item(0, 4).text(), "3,000만 냥")

                # Even though 증장천왕 was slot 5, it must appear FIRST with ★ in session detail!
                self.assertIn("★ 증장천왕 +2.43억", window._lbl_session_detail.text())
                self.assertIn("부서진 팔찌×10(390만)", window._lbl_session_detail.text())

                # Switching starred mercenary dynamically updates headers & values
                window.set_pinned_unit_name("맹획", save=False)
                self.assertEqual(window._lbl_day_exp.text(), "+2,000만")
                self.assertEqual(window._date_sessions_table.horizontalHeaderItem(3).text(), "★ 맹획 EXP")
                self.assertEqual(window._date_sessions_table.item(0, 3).text(), "+2,000만")
                self.assertEqual(window._ground_compare_table.item(0, 3).text(), "+2,000만")
            finally:
                window.close()
                app.processEvents()


if __name__ == "__main__":
    unittest.main()
