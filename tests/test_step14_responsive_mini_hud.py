"""Step 14 tests: Responsive Mini HUD FlowLayout, breakpoints, presets, shout badge, and geometry persistence."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core.config import AppConfig, load_app_config, save_app_config
from core.events import ChatEvent


class TestResponsiveMiniHud(unittest.TestCase):
    def test_mini_hud_geometry_config_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "config.json"
            cfg = AppConfig()
            cfg.overlay.mini_x = 1120
            cfg.overlay.mini_y = 32
            cfg.overlay.mini_width = 410
            cfg.overlay.mini_layout_mode = "compact"
            save_app_config(cfg, cfg_path)

            loaded = load_app_config(cfg_path)
            self.assertEqual(loaded.overlay.mini_x, 1120)
            self.assertEqual(loaded.overlay.mini_y, 32)
            self.assertEqual(loaded.overlay.mini_width, 410)
            self.assertEqual(loaded.overlay.mini_layout_mode, "compact")

            # Invalid layout mode or out-of-range mini_width gets safely clamped/defaulted
            raw = cfg_path.read_text("utf-8").replace('"compact"', '"weird_mode"').replace("410", "90")
            cfg_path.write_text(raw, "utf-8")
            clamped = load_app_config(cfg_path)
            self.assertEqual(clamped.overlay.mini_layout_mode, "auto")
            self.assertEqual(clamped.overlay.mini_width, 220)

    def test_flow_layout_wraps_rows_and_skips_hidden_widgets(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication, QLabel, QWidget
        from ui.overlay import _FlowLayout

        _app = QApplication.instance() or QApplication([])
        host = QWidget()
        layout = _FlowLayout(host, margin=0, h_spacing=4, v_spacing=4)

        labels: list[QLabel] = []
        for idx in range(5):
            lbl = QLabel(f"CHIP-{idx}")
            lbl.setFixedSize(90, 22)
            layout.addWidget(lbl)
            labels.append(lbl)

        # Wide enough for all 5 chips on 1 row: 5*90 + 4*4 = 466
        self.assertEqual(layout.row_count_for_width(500), 1)
        h_wide = layout.heightForWidth(500)

        # Medium width fits 2 chips per row (90+4+90=184 <= 220 < 278) -> 3 rows
        self.assertEqual(layout.row_count_for_width(220), 3)
        h_med = layout.heightForWidth(220)
        self.assertGreater(h_med, h_wide * 2)

        # Hidden widgets should not occupy any layout rows
        for lbl in labels[2:]:
            lbl.setVisible(False)
        self.assertEqual(layout.row_count_for_width(220), 1)
        self.assertEqual(layout.heightForWidth(220), h_wide)

    def test_responsive_mini_hud_tiers_presets_shout_badge_and_positions(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from ui.overlay import OverlayWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "cfg.json"
            cfg = AppConfig(db_path=str(Path(tmpdir) / "mini.db"))
            cfg.overlay.mini_hud_fields = [
                "online_time",
                "elapsed",
                "pinned_unit",
                "exp_per_hour",
                "total_revenue",
                "satiety",
            ]
            cfg.overlay.pinned_unit_name = "증장천왕"

            window = OverlayWindow(config=cfg, config_path=cfg_path)
            try:
                window.show()
                window.set_mini_hud_mode(True)
                app.processEvents()
                self.assertTrue(window._mini_hud_mode)

                # 1) Wide tier (>= 520px): full text buttons, inline layout
                window.resize(740, window.height())
                app.processEvents()
                self.assertEqual(window._mini_responsive_tier, "wide")
                self.assertFalse(window._mini_stacked)
                self.assertEqual(window._btn_expand_hud.text(), "펼치기")
                self.assertEqual(window._btn_mini_settings.text(), "설정")
                self.assertEqual(window._btn_mini_click_through.text(), "투과")
                h_wide = window.height()

                # 2) Medium tier (340..519px): compact icon buttons, inline wrapping
                window.resize(420, window.height())
                app.processEvents()
                self.assertEqual(window._mini_responsive_tier, "medium")
                self.assertFalse(window._mini_stacked)
                self.assertEqual(window._btn_expand_hud.text(), "⤢")
                self.assertEqual(window._btn_mini_settings.text(), "⚙")
                self.assertEqual(window._btn_mini_click_through.text(), "👁")

                # 3) Narrow / Corner Card tier (< 340px): stacked layout + taller auto-height + state label
                window.resize(265, window.height())
                app.processEvents()
                self.assertEqual(window._mini_responsive_tier, "narrow")
                self.assertTrue(window._mini_stacked)
                self.assertFalse(window._mini_state_label.isHidden())
                self.assertGreater(window.height(), h_wide)

                # 4) Dynamic top accent border & state label update with hunting state
                window._analytics.start_hunting()
                window._sync_hunt_buttons()
                self.assertEqual(window._mini_state_label.text(), "측정 중")
                self.assertIn("#22C55E", window._mini_hud_bar.styleSheet())

                window._analytics.pause_hunting()
                window._sync_hunt_buttons()
                self.assertEqual(window._mini_state_label.text(), "일시정지")
                self.assertIn("#FBBF24", window._mini_hud_bar.styleSheet())

                # 5) Quick field toggle adds/removes chips live and updates summary
                window._toggle_mini_field_quick("battle_count", True)
                self.assertIn("battle_count", window._config.overlay.mini_hud_fields)
                self.assertIn("전투", window._mini_summary_label.text())
                window._toggle_mini_field_quick("battle_count", False)
                self.assertNotIn("battle_count", window._config.overlay.mini_hud_fields)

                # 6) Preset switching updates width & layout mode
                window._apply_mini_preset("compact", 275)
                app.processEvents()
                self.assertEqual(window._config.overlay.mini_layout_mode, "compact")
                self.assertEqual(window._config.overlay.mini_width, 275)
                self.assertTrue(window._mini_stacked)

                window._apply_mini_preset("horizontal", 720)
                app.processEvents()
                self.assertEqual(window._mini_responsive_tier, "wide")
                self.assertFalse(window._mini_stacked)

                # 7) Click-through state syncs with mini button
                window.set_click_through(True)
                self.assertTrue(window._btn_mini_click_through.isChecked())
                window.set_click_through(False)
                self.assertFalse(window._btn_mini_click_through.isChecked())

                # 8) Unread shout alert badge appears in Mini HUD & jumps to Shout tab on click
                window._shout_alerts.add_keyword("증장")
                self.assertTrue(window._btn_mini_shout_badge.isHidden())
                window._handle_shout_event_ui(
                    ChatEvent(
                        timestamp=200.0,
                        opcode=0x1771,
                        channel="shout",
                        sender_name="장사꾼",
                        message="증장천왕 부적 팝니다",
                    )
                )
                self.assertFalse(window._btn_mini_shout_badge.isHidden())
                self.assertIn("1", window._btn_mini_shout_badge.text())

                # Clicking badge expands overlay & switches to 사통팔달 tab, clearing badge
                window._jump_to_shout_tab_from_mini()
                app.processEvents()
                self.assertFalse(window._mini_hud_mode)
                self.assertEqual(window._tabs.currentIndex(), window._shout_tab_index)
                self.assertTrue(window._btn_mini_shout_badge.isHidden())
                self.assertEqual(window._unread_shout_alerts, 0)

                # 9) Separate Mini HUD position is persisted across toggle
                window.set_mini_hud_mode(True)
                window.move(310, 95)
                window.set_mini_hud_mode(False)
                self.assertEqual(window._config.overlay.mini_x, 310)
                self.assertEqual(window._config.overlay.mini_y, 95)
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
