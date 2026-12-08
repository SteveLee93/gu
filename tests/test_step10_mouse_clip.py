"""Tests for BattleStateEvent emission and safe MouseClipManager transitions."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from core.capture import CapturedPacket
from core.events import BattleStateEvent
from core.mouse_clip import MouseClipManager, ScreenRect
from core.parser import GersangParser
from core.reassembler import TcpStreamReassembler


class _FakeClipBackend:
    def __init__(self) -> None:
        self.foreground: tuple[str, ScreenRect] | None = None
        self.clip_history: list[ScreenRect | None] = []

    def get_foreground_process_and_rect(self) -> tuple[str, ScreenRect] | None:
        return self.foreground

    def clip_cursor(self, rect: ScreenRect | None) -> bool:
        self.clip_history.append(rect)
        return True


class TestMouseClipManager(unittest.TestCase):
    def test_battle_enter_focus_loss_refocus_and_exit(self) -> None:
        backend = _FakeClipBackend()
        game_rect = ScreenRect(100, 100, 1124, 868)
        browser_rect = ScreenRect(0, 0, 1920, 1080)
        backend.foreground = ("Gersang.exe", game_rect)

        mgr = MouseClipManager(target_process="Gersang.exe", enabled=True, backend=backend)
        self.assertFalse(mgr.is_clipped)

        # Enter combat while game is foreground -> clips cursor to game client rect
        self.assertTrue(mgr.set_in_battle(True))
        self.assertTrue(mgr.is_clipped)
        self.assertEqual(backend.clip_history[-1], game_rect)

        # User Alt-Tabs to Chrome -> sync() immediately releases cursor
        backend.foreground = ("chrome.exe", browser_rect)
        self.assertFalse(mgr.sync())
        self.assertFalse(mgr.is_clipped)
        self.assertIsNone(backend.clip_history[-1])

        # User focuses back to Gersang while still in combat -> re-clips
        backend.foreground = ("Gersang.exe", game_rect)
        self.assertTrue(mgr.sync())
        self.assertTrue(mgr.is_clipped)
        self.assertEqual(backend.clip_history[-1], game_rect)

        # Emergency unlock (F11) stays unlocked for remainder of this battle
        mgr.emergency_unlock()
        self.assertFalse(mgr.is_clipped)
        self.assertIsNone(backend.clip_history[-1])
        self.assertFalse(mgr.sync())

        # Exit combat -> resets emergency unlock; next battle clips again cleanly
        mgr.set_in_battle(False)
        self.assertTrue(mgr.set_in_battle(True))
        self.assertTrue(mgr.is_clipped)

        # Disable option -> immediately releases
        mgr.set_enabled(False)
        self.assertFalse(mgr.is_clipped)
        self.assertIsNone(backend.clip_history[-1])

    def test_real_dump_emits_balanced_battle_enter_and_exit_events(self) -> None:
        dump_path = Path("captures/packet_dump_20261206_181520.jsonl")
        if not dump_path.exists():
            self.skipTest("실제 전투 덤프 파일이 없어 건너뜁니다.")

        recs = [json.loads(l) for l in dump_path.read_text("utf-8").splitlines() if l.strip()]
        parser = GersangParser()
        reasm = TcpStreamReassembler(framer=parser.preferred_framer(), server_ip="211.233.83.98")

        transitions: list[bool] = []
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
                    if isinstance(ev, BattleStateEvent):
                        transitions.append(ev.in_battle)

        # Real dump contains 3 full battles -> 3 balanced True/False pairs!
        self.assertEqual(transitions, [True, False, True, False, True, False])


if __name__ == "__main__":
    unittest.main()
