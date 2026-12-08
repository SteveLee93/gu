"""Tests for S2C 0x1F82 world shout parsing, ShoutAlertManager, and Overlay shout tab."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path

from core.config import AppConfig
from core.events import ChatEvent
from core.parser import GersangParser
from core.reassembler import ReassembledFrame, StreamKey
from core.shout_alerts import ShoutAlertManager


def _make_0x1f82_frame(sender: str, message: str, flag: int = 0x00) -> ReassembledFrame:
    name_raw = sender.encode("cp949").ljust(20, b"\x00")[:20]
    msg_raw = message.encode("cp949") + b"\x00"
    body = name_raw + bytes([flag]) + msg_raw.ljust(47, b"\x00")
    wire = struct.pack("<HBI", 7 + len(body), 0, 0x1F82) + body
    return ReassembledFrame(
        timestamp=1000.0,
        stream_key=StreamKey("211.233.83.98", 8000, "192.168.0.5", 54548),
        protocol="TCP",
        payload=wire,
        direction="S2C",
    )


class TestWorldShoutAndAlerts(unittest.TestCase):
    def test_gersang_parser_0x1f82_world_shout(self) -> None:
        parser = GersangParser()
        frame = _make_0x1f82_frame("칠성사", "고궁깃 10.5 삽니다", flag=0x00)
        events = parser.parse(frame)
        self.assertGreaterEqual(len(events), 1)
        self.assertIsInstance(events[0], ChatEvent)
        assert isinstance(events[0], ChatEvent)
        self.assertEqual(events[0].channel, "shout")
        self.assertEqual(events[0].sender_name, "칠성사")
        self.assertEqual(events[0].message, "고궁깃 10.5 삽니다")

    def test_shout_alert_manager_matching_persistence_and_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "shout_alerts.json"
            mgr = ShoutAlertManager(path=path, dedup_cooldown_sec=30.0)
            self.assertTrue(mgr.add_keyword("청혼상류봉"))
            self.assertTrue(mgr.add_keyword("종리권"))
            self.assertFalse(mgr.add_keyword("청혼 상류봉"))  # duplicate normalized

            # Reload persistence check
            mgr2 = ShoutAlertManager(path=path, dedup_cooldown_sec=30.0)
            self.assertEqual(mgr2.keywords, ["청혼상류봉", "종리권"])

            # Normal chat is ignored
            normal = ChatEvent(
                timestamp=10.0,
                opcode=0x000C,
                channel="normal",
                sender_name="아마복서",
                message="종리권 좋나요",
            )
            self.assertIsNone(mgr2.evaluate(normal, now=10.0))

            # Matching shout triggers alert
            shout = ChatEvent(
                timestamp=10.0,
                opcode=0x1F82,
                channel="shout",
                sender_name="은단향",
                message="청혼 상류봉 15.5 삽니다",
            )
            m1 = mgr2.evaluate(shout, now=100.0)
            self.assertIsNotNone(m1)
            assert m1 is not None
            self.assertEqual(m1.matched_keywords, ("청혼상류봉",))
            self.assertFalse(m1.is_duplicate)

            # Same shout within 30s cooldown flagged as duplicate spam
            m2 = mgr2.evaluate(shout, now=110.0)
            self.assertIsNotNone(m2)
            assert m2 is not None
            self.assertTrue(m2.is_duplicate)

            # After cooldown expires, alerts again
            m3 = mgr2.evaluate(shout, now=135.0)
            self.assertIsNotNone(m3)
            assert m3 is not None
            self.assertFalse(m3.is_duplicate)

            # Remove keyword
            self.assertTrue(mgr2.remove_keyword("청혼상류봉"))
            self.assertIsNone(mgr2.evaluate(shout, now=200.0))

    def test_overlay_shout_tab_and_unread_badge(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from ui.overlay import OverlayWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = AppConfig(db_path=str(tmp / "test.db"))
            window = OverlayWindow(config=cfg, config_path=tmp / "config.json")
            try:
                # Isolate shout alerts to temp path & disable sound during test
                window._shout_alerts = ShoutAlertManager(path=tmp / "alerts.json")
                window._chk_shout_sound.setChecked(False)
                window._chk_shout_toast.setChecked(False)

                window._shout_kw_edit.setText("종리권, 고궁깃")
                window._add_shout_keyword()
                self.assertEqual(window._shout_alerts.keywords, ["종리권", "고궁깃"])

                # Stay on tab 0 ("사냥 / 수익") and receive a matching shout
                window._tabs.setCurrentIndex(0)
                window._on_event_received(
                    ChatEvent(
                        timestamp=1000.0,
                        opcode=0x1F82,
                        channel="shout",
                        sender_name="잎새주세요",
                        message="팜]종리권35",
                    )
                )
                app.processEvents()

                self.assertEqual(window._shout_table.rowCount(), 1)
                self.assertEqual(window._shout_table.item(0, 3).text(), "종리권")
                self.assertIn("(1)", window._tabs.tabText(window._shout_tab_index))

                # Switching to shout tab clears unread badge
                window._tabs.setCurrentIndex(window._shout_tab_index)
                app.processEvents()
                self.assertEqual(window._tabs.tabText(window._shout_tab_index), "사통팔달")
            finally:
                window.close()
                app.processEvents()


if __name__ == "__main__":
    unittest.main()
