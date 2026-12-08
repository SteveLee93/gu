"""Application configuration loader/saver backed by config.json."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.json"

MINI_HUD_FIELD_OPTIONS: tuple[tuple[str, str], ...] = (
    ("online_time", "캐릭터 접속 시간 (🕒 1시간 23분)"),
    ("elapsed", "사냥 측정 시간 (⏱ 00:00:00)"),
    ("pinned_unit", "지정 용병 누적 EXP (★ 증장천왕 등)"),
    ("total_exp", "전체 총 획득 경험치 (총 +EXP)"),
    ("exp_per_hour", "시간당 경험치 (EXP/h)"),
    ("total_revenue", "누적 수익 (냥)"),
    ("revenue_per_hour", "시간당 수익 (냥/h)"),
    ("battle_count", "전투 / 처치 수"),
    ("satiety", "실시간 포만감"),
    ("map_info", "맵 주변 유저 · 몬스터(좌판)"),
    ("mouse_clip", "마우스 가두기 상태"),
    ("top_unit", "1위 용병 누적 EXP (자동)"),
)

DEFAULT_MINI_HUD_FIELDS: tuple[str, ...] = (
    "elapsed",
    "pinned_unit",
    "exp_per_hour",
    "total_revenue",
    "satiety",
    "map_info",
)


@dataclass(slots=True)
class CaptureSettings:
    interface: str = ""
    protocol: str = "tcp"
    target_ip: str = ""
    target_port: int | None = None
    target_process: str = "Gersang.exe"
    bpf_filter: str = ""
    queue_maxsize: int = 4096
    record_pcap_path: str = ""
    parser: str = "gersang"


@dataclass(slots=True)
class ReassemblerSettings:
    mode: str = "length"
    length_header_size: int = 2
    length_byteorder: str = "little"
    length_includes_header: bool = True
    max_frame_size: int = 65536
    stream_timeout_sec: float = 300.0


@dataclass(slots=True)
class OverlaySettings:
    x: int = 80
    y: int = 80
    width: int = 580
    height: int = 460
    opacity: float = 0.90
    click_through: bool = False
    auto_mouse_clip_in_battle: bool = False
    auto_start_hunting: bool = True
    afk_pause_minutes: int = 3
    satiety_alert_threshold: int = 300
    shop_bonus_pct: int = 30
    auto_hide_when_unfocused: bool = False
    auto_reconnect_enabled: bool = True
    mini_hud_mode: bool = False
    mini_x: int | None = None
    mini_y: int | None = None
    mini_width: int = 0
    mini_layout_mode: str = "auto"
    pinned_unit_name: str = ""
    mini_hud_fields: list[str] = field(default_factory=lambda: list(DEFAULT_MINI_HUD_FIELDS))
    hotkey_toggle_mini_hud: str = "F8"
    hotkey_toggle_visible: str = "F9"
    hotkey_toggle_click_through: str = "F10"
    field_monster_overlay_enabled: bool = False
    field_overlay_only_last_hunted: bool = True
    field_overlay_battle_reveal_enabled: bool = False
    field_overlay_battle_reveal_sec: int = 5
    field_overlay_show_in_battle: bool = False
    field_overlay_tile_w: int = 64
    field_overlay_tile_h: int = 32
    field_overlay_offset_x: int = 0
    field_overlay_offset_y: int = -24
    field_overlay_axis_mode: str = "iso_std"


@dataclass(slots=True)
class LauncherSettings:
    server: str = "main"
    client_paths: dict[str, list[str]] = field(
        default_factory=lambda: {
            "main": ["", "", ""],
            "test": ["", "", ""],
            "inak": ["", "", ""],
        }
    )
    selected_slot: int = 0
    last_account_id: str = ""
    delete_patch_temp: bool = True
    patch_all_clients: bool = True
    remember_game_window_pos: bool = True
    auto_release_webview_after_launch: bool = True
    saved_window_positions: dict[str, list[int]] = field(default_factory=dict)


@dataclass(slots=True)
class AppConfig:
    capture: CaptureSettings = field(default_factory=CaptureSettings)
    reassembler: ReassemblerSettings = field(default_factory=ReassemblerSettings)
    overlay: OverlaySettings = field(default_factory=OverlaySettings)
    launcher: LauncherSettings = field(default_factory=LauncherSettings)
    db_path: str = "data/gersang_utility.db"
    game_dir: str = r"C:\AKInteractive\Test\AKInteractive\GerTest"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_app_config(path: str | Path = DEFAULT_CONFIG_PATH) -> AppConfig:
    """Load AppConfig from JSON, applying defaults for any missing keys."""
    cfg_path = Path(path)
    if not cfg_path.exists():
        return AppConfig()

    with cfg_path.open("r", encoding="utf-8") as fp:
        raw: dict[str, Any] = json.load(fp)

    cap_raw = raw.get("capture", {})
    reasm_raw = raw.get("reassembler", {})
    ov_raw = raw.get("overlay", {})
    launcher_raw = raw.get("launcher", {})

    port_val = cap_raw.get("target_port")
    target_port = int(port_val) if port_val not in (None, "") else None

    capture = CaptureSettings(
        interface=str(cap_raw.get("interface") or ""),
        protocol=str(cap_raw.get("protocol") or "tcp").lower(),
        target_ip=str(cap_raw.get("target_ip") or ""),
        target_port=target_port,
        target_process=str(cap_raw.get("target_process") or "Gersang.exe"),
        bpf_filter=str(cap_raw.get("bpf_filter") or ""),
        queue_maxsize=int(cap_raw.get("queue_maxsize", 4096)),
        record_pcap_path=str(cap_raw.get("record_pcap_path") or ""),
        parser=str(cap_raw.get("parser") or "gersang").lower(),
    )

    reassembler = ReassemblerSettings(
        mode=str(reasm_raw.get("mode") or "length").lower(),
        length_header_size=int(reasm_raw.get("length_header_size", 2)),
        length_byteorder=str(reasm_raw.get("length_byteorder") or "little"),
        length_includes_header=bool(reasm_raw.get("length_includes_header", True)),
        max_frame_size=int(reasm_raw.get("max_frame_size", 65536)),
        stream_timeout_sec=float(reasm_raw.get("stream_timeout_sec", 300.0)),
    )

    raw_mini_fields = ov_raw.get("mini_hud_fields")
    valid_keys = {k for k, _ in MINI_HUD_FIELD_OPTIONS}
    if isinstance(raw_mini_fields, list):
        mini_fields = [str(k) for k in raw_mini_fields if str(k) in valid_keys]
    else:
        mini_fields = list(DEFAULT_MINI_HUD_FIELDS)

    raw_mini_x = ov_raw.get("mini_x")
    raw_mini_y = ov_raw.get("mini_y")
    mini_x = int(raw_mini_x) if raw_mini_x not in (None, "") else None
    mini_y = int(raw_mini_y) if raw_mini_y not in (None, "") else None
    raw_mini_w = int(ov_raw.get("mini_width", 0) or 0)
    mini_width = max(220, min(1200, raw_mini_w)) if raw_mini_w > 0 else 0
    raw_mini_layout = str(ov_raw.get("mini_layout_mode") or "auto").lower()
    if raw_mini_layout not in ("auto", "horizontal", "compact"):
        raw_mini_layout = "auto"

    overlay = OverlaySettings(
        x=int(ov_raw.get("x", 80)),
        y=int(ov_raw.get("y", 80)),
        width=int(ov_raw.get("width", 580)),
        height=int(ov_raw.get("height", 460)),
        opacity=float(ov_raw.get("opacity", 0.90)),
        click_through=bool(ov_raw.get("click_through", False)),
        auto_mouse_clip_in_battle=bool(ov_raw.get("auto_mouse_clip_in_battle", False)),
        auto_start_hunting=bool(ov_raw.get("auto_start_hunting", True)),
        afk_pause_minutes=max(0, int(ov_raw.get("afk_pause_minutes", 3))),
        satiety_alert_threshold=max(0, int(ov_raw.get("satiety_alert_threshold", 300))),
        shop_bonus_pct=max(0, min(100, int(ov_raw.get("shop_bonus_pct", 30)))),
        auto_hide_when_unfocused=bool(ov_raw.get("auto_hide_when_unfocused", False)),
        auto_reconnect_enabled=bool(ov_raw.get("auto_reconnect_enabled", True)),
        mini_hud_mode=bool(ov_raw.get("mini_hud_mode", False)),
        mini_x=mini_x,
        mini_y=mini_y,
        mini_width=mini_width,
        mini_layout_mode=raw_mini_layout,
        pinned_unit_name=str(ov_raw.get("pinned_unit_name") or ""),
        mini_hud_fields=mini_fields,
        hotkey_toggle_mini_hud=str(ov_raw.get("hotkey_toggle_mini_hud") or "F8"),
        hotkey_toggle_visible=str(ov_raw.get("hotkey_toggle_visible") or "F9"),
        hotkey_toggle_click_through=str(ov_raw.get("hotkey_toggle_click_through") or "F10"),
        field_monster_overlay_enabled=bool(ov_raw.get("field_monster_overlay_enabled", False)),
        field_overlay_only_last_hunted=bool(ov_raw.get("field_overlay_only_last_hunted", True)),
        field_overlay_battle_reveal_enabled=bool(ov_raw.get("field_overlay_battle_reveal_enabled", False)),
        field_overlay_battle_reveal_sec=max(0, min(60, int(ov_raw.get("field_overlay_battle_reveal_sec", 5)))),
        field_overlay_show_in_battle=bool(ov_raw.get("field_overlay_show_in_battle", False)),
        field_overlay_tile_w=max(16, min(160, int(ov_raw.get("field_overlay_tile_w", 64)))),
        field_overlay_tile_h=max(8, min(96, int(ov_raw.get("field_overlay_tile_h", 32)))),
        field_overlay_offset_x=max(-400, min(400, int(ov_raw.get("field_overlay_offset_x", 0)))),
        field_overlay_offset_y=max(-400, min(400, int(ov_raw.get("field_overlay_offset_y", -24)))),
        field_overlay_axis_mode=(
            str(ov_raw.get("field_overlay_axis_mode") or "iso_std")
            if str(ov_raw.get("field_overlay_axis_mode") or "iso_std")
            in ("iso_std", "iso_flip_x", "ortho")
            else "iso_std"
        ),
    )

    raw_client_paths = launcher_raw.get("client_paths")
    client_paths: dict[str, list[str]] = {
        "main": ["", "", ""],
        "test": ["", "", ""],
        "inak": ["", "", ""],
    }
    if isinstance(raw_client_paths, dict):
        for srv_key in ("main", "test", "inak"):
            vals = raw_client_paths.get(srv_key)
            if isinstance(vals, list):
                padded = [str(v or "") for v in vals[:3]]
                while len(padded) < 3:
                    padded.append("")
                client_paths[srv_key] = padded

    raw_server = str(launcher_raw.get("server") or "main").lower()
    if raw_server not in ("main", "test", "inak"):
        raw_server = "main"

    raw_saved_pos = launcher_raw.get("saved_window_positions")
    saved_window_positions: dict[str, list[int]] = {}
    if isinstance(raw_saved_pos, dict):
        for k, v in raw_saved_pos.items():
            key_str = str(k or "").strip()
            if key_str and isinstance(v, list) and len(v) == 2:
                try:
                    saved_window_positions[key_str] = [int(v[0]), int(v[1])]
                except (TypeError, ValueError):
                    pass

    launcher = LauncherSettings(
        server=raw_server,
        client_paths=client_paths,
        selected_slot=max(0, min(2, int(launcher_raw.get("selected_slot", 0)))),
        last_account_id=str(launcher_raw.get("last_account_id") or ""),
        delete_patch_temp=bool(launcher_raw.get("delete_patch_temp", True)),
        patch_all_clients=bool(launcher_raw.get("patch_all_clients", True)),
        remember_game_window_pos=bool(launcher_raw.get("remember_game_window_pos", True)),
        auto_release_webview_after_launch=bool(
            launcher_raw.get("auto_release_webview_after_launch", True)
        ),
        saved_window_positions=saved_window_positions,
    )

    return AppConfig(
        capture=capture,
        reassembler=reassembler,
        overlay=overlay,
        launcher=launcher,
        db_path=str(raw.get("db_path") or "data/gersang_utility.db"),
        game_dir=str(raw.get("game_dir") or r"C:\AKInteractive\Test\AKInteractive\GerTest"),
    )


def save_app_config(config: AppConfig, path: str | Path = DEFAULT_CONFIG_PATH) -> None:
    """Persist AppConfig to JSON with UTF-8 encoding."""
    cfg_path = Path(path)
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    with cfg_path.open("w", encoding="utf-8") as fp:
        json.dump(config.to_dict(), fp, ensure_ascii=False, indent=2)
