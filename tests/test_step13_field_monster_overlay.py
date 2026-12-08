"""Step 13 tests: Field monster coordinates (0x03EE), battle-state (0x044C), and click-through overlay."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct

import pytest

from core.config import AppConfig, load_app_config, save_app_config
from core.events import BattleStateEvent, FieldEntity, FieldRadarEvent
from core.parser.gersang_parser import (
    GersangParser,
    WORLD_OP_BATTLE_RETURN,
    WORLD_OP_BATTLE_START_ENEMY,
    WORLD_OP_BATTLE_START_PLAYER,
    WORLD_OP_BATTLE_STATE,
    WORLD_OP_FIELD_DESPAWN,
    WORLD_OP_FIELD_SPAWN,
    WORLD_OP_MOVE,
)
from core.reassembler import ReassembledFrame, StreamKey


def _build_s2c_frame(opcode: int, body: bytes, ts: float = 100.0) -> ReassembledFrame:
    total_len = 7 + len(body)
    payload = struct.pack("<HBI", total_len, 0x00, opcode) + body
    return ReassembledFrame(
        timestamp=ts,
        protocol="TCP",
        stream_key=StreamKey("211.233.83.98", 8000, "192.168.0.10", 50000),
        direction="S2C",
        payload=payload,
    )


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def test_field_monster_spawn_move_uleb128_battle_state_and_despawn() -> None:
    parser = GersangParser()

    # 1) Register self entity ID 0x11C6 via 0x044D
    body_44d = struct.pack("<H", 0x11C6) + b"\x00" * 26
    parser.parse(_build_s2c_frame(WORLD_OP_BATTLE_START_PLAYER, body_44d, ts=1.0))

    # 2) Spawn self (0x11C6) at (100, 100) and monster (0x8B52) at (102, 100)
    body_self = struct.pack("<HHHHH", 0x11C6, 302, 100, 100, 0x4201) + b"\x00" * 12
    parser.parse(_build_s2c_frame(WORLD_OP_FIELD_SPAWN, body_self, ts=2.0))

    body_mon = struct.pack("<HHHHH", 0x8B52, 302, 102, 100, 15434) + b"\x00" * 12
    evs = parser.parse(_build_s2c_frame(WORLD_OP_FIELD_SPAWN, body_mon, ts=2.5))
    radar_evs = [e for e in evs if isinstance(e, FieldRadarEvent)]
    assert len(radar_evs) == 1
    r0 = radar_evs[0]
    assert (r0.self_x, r0.self_y) == (100, 100)
    assert len(r0.monsters) == 1
    assert r0.monsters[0].eid == 0x8B52
    assert (r0.monsters[0].x, r0.monsters[0].y) == (102, 100)
    assert r0.monsters[0].in_battle is False

    # 3) Move both self (to 155, 130 -> tests >127 LEB128!) and monster (to 157, 131) via 0x03EE
    body_move = (
        bytes([2])
        + _encode_uleb128(0x11C6)
        + _encode_uleb128(155)
        + _encode_uleb128(130)
        + b"\x00"
        + _encode_uleb128(0x8B52)
        + _encode_uleb128(157)
        + _encode_uleb128(131)
        + b"\x00"
    )
    evs_move = parser.parse(_build_s2c_frame(WORLD_OP_MOVE, body_move, ts=3.0))
    r1 = next(e for e in evs_move if isinstance(e, FieldRadarEvent))
    assert (r1.self_x, r1.self_y) == (155, 130)
    assert (r1.monsters[0].x, r1.monsters[0].y) == (157, 131)
    assert r1.monsters[0].in_battle is False

    # 4) Another player engages monster 0x8B52 -> 0x044C marks it in_battle=True!
    body_44c = struct.pack("<HH", 0x8B52, 1)
    evs_busy = parser.parse(_build_s2c_frame(WORLD_OP_BATTLE_STATE, body_44c, ts=4.0))
    r2 = next(e for e in evs_busy if isinstance(e, FieldRadarEvent))
    assert r2.monsters[0].in_battle is True

    # 5) Monster dies/despawns via 0x03FA -> removed cleanly!
    body_desp = struct.pack("<HH", 0x8B52, 0)
    evs_desp = parser.parse(_build_s2c_frame(WORLD_OP_FIELD_DESPAWN, body_desp, ts=8.0))
    r3 = next(e for e in evs_desp if isinstance(e, FieldRadarEvent))
    assert r3.monsters == ()

    # 6) While player is INSIDE battle, outside field spawns & moves keep updating,
    #    and 0x0FA4 battle return immediately emits fresh FieldRadarEvent(in_battle=False)!
    # Spawn two field monsters of different kinds (15178 vs 15434) near player (155, 130)
    body_target = struct.pack("<HHHHH", 0x9101, 302, 155, 131, 15178) + b"\x00" * 12
    body_other = struct.pack("<HHHHH", 0x9100, 302, 156, 130, 15434) + b"\x00" * 12
    parser.parse(_build_s2c_frame(WORLD_OP_FIELD_SPAWN, body_target, ts=9.5))
    parser.parse(_build_s2c_frame(WORLD_OP_FIELD_SPAWN, body_other, ts=9.6))

    # 0x044E lists squad sub-monster 15434 first, but immediate 0x044C (+0.00s) is eid 0x9101 (kind 15178)!
    body_44e = struct.pack("<II", 5, 15434) + b"\x00" * 20
    parser.parse(_build_s2c_frame(WORLD_OP_BATTLE_START_ENEMY, body_44e, ts=10.0))
    evs_eng = parser.parse(_build_s2c_frame(WORLD_OP_BATTLE_STATE, struct.pack("<HH", 0x9101, 1), ts=10.0))
    r_eng = next(e for e in evs_eng if isinstance(e, FieldRadarEvent))
    assert r_eng.last_hunted_kind == 15178

    # Another monster of kind 15178 spawns outside while we are still fighting!
    body_out_mob = struct.pack("<HHHHH", 0x9102, 302, 157, 130, 15178) + b"\x00" * 12
    evs_mid = parser.parse(_build_s2c_frame(WORLD_OP_FIELD_SPAWN, body_out_mob, ts=12.0))
    r_mid = next(e for e in evs_mid if isinstance(e, FieldRadarEvent))
    assert r_mid.in_battle is True
    assert r_mid.last_hunted_kind == 15178
    assert any(m.eid == 0x9102 and m.kind == 15178 for m in r_mid.monsters)

    # Battle ends via 0x0FA4 -> immediate FieldRadarEvent(in_battle=False) with last_hunted_kind=15178 ready!
    evs_ret = parser.parse(_build_s2c_frame(WORLD_OP_BATTLE_RETURN, b"\x01\x01" + b"\x00" * 10, ts=14.0))
    r_ret = next(e for e in evs_ret if isinstance(e, FieldRadarEvent))
    assert r_ret.in_battle is False
    assert r_ret.last_hunted_kind == 15178
    assert any(m.eid == 0x9102 and not m.in_battle for m in r_ret.monsters)


def test_real_capture_20261208_emits_attackable_and_in_battle_monsters() -> None:
    dump_path = Path("captures/packet_dump_20261208_100339.jsonl")
    if not dump_path.exists():
        pytest.skip("20261208 실제 덤프 파일이 없어 건너뜁니다.")

    parser = GersangParser()
    saw_self_pos = False
    saw_attackable = False
    saw_in_battle = False
    saw_hunted_15178 = False

    for line in dump_path.read_text("utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("kind") != "frame":
            continue
        frame = ReassembledFrame(
            timestamp=float(r["timestamp"]),
            protocol=r["protocol"],
            stream_key=StreamKey(r["src_ip"], int(r["src_port"]), r["dst_ip"], int(r["dst_port"])),
            direction=r["direction"],
            payload=bytes.fromhex(r["hex"]),
        )
        for ev in parser.parse(frame):
            if isinstance(ev, FieldRadarEvent):
                if ev.self_eid == 0x11C6 and ev.self_x is not None:
                    saw_self_pos = True
                if ev.last_hunted_kind == 15178:
                    saw_hunted_15178 = True
                if any(not m.in_battle for m in ev.monsters):
                    saw_attackable = True
                if any(m.in_battle for m in ev.monsters):
                    saw_in_battle = True

    assert saw_self_pos is True
    assert saw_attackable is True
    assert saw_in_battle is True
    assert saw_hunted_15178 is True


def test_projection_and_click_through_overlay_offscreen(tmp_path: Path) -> None:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication
    from ui.field_overlay import (
        FieldMonsterOverlayWindow,
        FieldOverlayCalibration,
        project_tile_to_viewport,
    )
    from ui.overlay import OverlayWindow
    from ui.settings_dialog import SettingsDialog

    app = QApplication.instance() or QApplication([])
    assert app is not None

    cal = FieldOverlayCalibration(tile_w=64, tile_h=32, offset_x=0, offset_y=-24, axis_mode="iso_std")
    sx, sy = project_tile_to_viewport(101, 100, 100, 100, 1024, 768, cal)
    assert sx == pytest.approx(512.0 + 32.0)
    assert sy == pytest.approx(384.0 - 24.0 + 16.0)

    cal_flip = FieldOverlayCalibration(tile_w=64, tile_h=32, offset_x=0, offset_y=0, axis_mode="iso_flip_x")
    fx, fy = project_tile_to_viewport(101, 100, 100, 100, 1024, 768, cal_flip)
    assert fx == pytest.approx(512.0 - 32.0)
    assert fy == pytest.approx(384.0 + 16.0)

    ov_win = FieldMonsterOverlayWindow(calibration=cal, enabled=True)
    ov_win.resize(1024, 768)
    assert bool(ov_win.windowFlags() & Qt.WindowType.WindowTransparentForInput)
    assert ov_win.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    assert ov_win.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

    radar = FieldRadarEvent(
        timestamp=100.0,
        opcode=WORLD_OP_MOVE,
        map_id=302,
        self_eid=0x11C6,
        self_x=100,
        self_y=100,
        in_battle=False,
        last_hunted_kind=15178,
        last_hunted_name="목표몹",
        monsters=(
            FieldEntity(0x8001, 15178, "목표몹", 101, 100, in_battle=False, spawned_at=99.0),
            FieldEntity(0x8002, 15178, "전투중목표몹", 100, 101, in_battle=True, spawned_at=50.0),
            FieldEntity(0x8003, 15434, "다른종류몹", 102, 100, in_battle=False, spawned_at=99.0),
        ),
    )
    ov_win.update_radar(radar)
    on_scr, _off = ov_win._compute_visible_markers()
    # only_last_hunted=True & show_in_battle=False -> ONLY attackable monster of kind 15178 (0x8001)!
    assert len(on_scr) == 1
    assert on_scr[0][0].eid == 0x8001
    assert on_scr[0][3] is True

    # Render test via QPixmap grab
    pix = ov_win.grab()
    assert not pix.isNull()

    # Disabling only_last_hunted shows other monster kinds too (0x8001 + 0x8003)
    cal.only_last_hunted = False
    ov_win.set_calibration(cal)
    on_scr_all, _ = ov_win._compute_visible_markers()
    assert {item[0].eid for item in on_scr_all} == {0x8001, 0x8003}

    # Enabling show_in_battle includes the occupied monster too
    cal.only_last_hunted = True
    cal.show_in_battle = True
    ov_win.set_calibration(cal)
    on_scr2, _ = ov_win._compute_visible_markers()
    assert {item[0].eid for item in on_scr2} == {0x8001, 0x8002}

    # Battle X-second delayed reveal test (battle_reveal_sec=5)
    cal.battle_reveal_enabled = True
    cal.battle_reveal_sec = 5
    ov_win.set_calibration(cal)
    ov_win.set_in_battle(True, now_mono=100.0)
    assert ov_win._should_display_now(now_mono=100.0) is False
    assert ov_win._should_display_now(now_mono=104.9) is False
    assert ov_win._should_display_now(now_mono=105.0) is True
    # Turning off battle_reveal_enabled hides overlay for entire battle duration
    cal.battle_reveal_enabled = False
    ov_win.set_calibration(cal)
    assert ov_win._should_display_now(now_mono=120.0) is False
    # Exiting battle makes it visible again immediately
    ov_win.set_in_battle(False, now_mono=121.0)
    assert ov_win._should_display_now(now_mono=121.0) is True
    ov_win.shutdown()

    # Config roundtrip & OverlayWindow / SettingsDialog integration
    cfg = AppConfig(db_path=str(tmp_path / "fo.db"))
    cfg.overlay.field_monster_overlay_enabled = True
    cfg.overlay.field_overlay_only_last_hunted = True
    cfg.overlay.field_overlay_battle_reveal_enabled = True
    cfg.overlay.field_overlay_battle_reveal_sec = 7
    cfg.overlay.field_overlay_tile_w = 56
    cfg.overlay.field_overlay_offset_y = -30
    cfg_path = tmp_path / "config.json"
    save_app_config(cfg, cfg_path)
    loaded = load_app_config(cfg_path)
    assert loaded.overlay.field_monster_overlay_enabled is True
    assert loaded.overlay.field_overlay_only_last_hunted is True
    assert loaded.overlay.field_overlay_battle_reveal_enabled is True
    assert loaded.overlay.field_overlay_battle_reveal_sec == 7
    assert loaded.overlay.field_overlay_tile_w == 56
    assert loaded.overlay.field_overlay_offset_y == -30

    main_win = OverlayWindow(config=loaded, config_path=cfg_path)
    assert main_win._btn_field_overlay.isChecked() is True
    main_win._on_event_received(radar)
    assert main_win._field_overlay._radar is radar
    main_win._on_event_received(BattleStateEvent(timestamp=101.0, opcode=0x044E, in_battle=True))
    assert main_win._field_overlay._in_battle is True

    dlg = SettingsDialog(loaded)
    assert dlg.chk_field_overlay.isChecked() is True
    assert dlg.chk_field_only_last_hunted.isChecked() is True
    assert dlg.chk_field_battle_reveal.isChecked() is True
    assert dlg.spin_field_battle_reveal_sec.value() == 7
    assert dlg.spin_field_tile_w.value() == 56
    dlg.close()
    main_win.close()
