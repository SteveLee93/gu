"""Portable ZIP export & import for Gersang Packet Utility saved user data.

Includes:
- Application & overlay/Mini HUD/launcher settings (`config.json`)
- Hunting session history & observed market price logs (`hunting_sessions.json`, `market_logs.json`)
- Custom item price overrides (`item_prices.json`)
- Shout alert & exclude keywords (`shout_alerts.json`)
- Custom map / monster / item dictionary (`gersang_dict.json`)

Security boundary:
- Machine-bound DPAPI credentials (`data/accounts.json`) and Chromium WebEngine
  session profiles (`data/web_profile/`) are intentionally NEVER exported.
"""

from __future__ import annotations

import datetime
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from core.config import AppConfig, DEFAULT_CONFIG_PATH, load_app_config, save_app_config
from core.item_pricing import DEFAULT_PRICE_BOOK_PATH
from core.parser.gersang_parser import DEFAULT_DICT_PATH
from core.shout_alerts import DEFAULT_SHOUT_ALERTS_PATH
from storage.db import DatabaseManager

BACKUP_APP_ID = "gersang-packet-utility"
BACKUP_SCHEMA_VERSION = 1

ImportMode = Literal["merge", "overwrite"]


@dataclass(frozen=True, slots=True)
class BackupSummary:
    """Summary of contents exported to or imported from a backup archive."""

    path: Path
    exported_at: str
    hunting_sessions: int = 0
    market_logs: int = 0
    item_prices: int = 0
    shout_keywords: int = 0
    shout_exclude_keywords: int = 0
    dict_maps: int = 0
    dict_monsters: int = 0
    dict_items: int = 0
    has_config: bool = False

    def format_korean_lines(self) -> str:
        dict_total = self.dict_maps + self.dict_monsters + self.dict_items
        parts = [
            f"• 환경 설정 (미니 HUD · 용병 · 창 위치 등): {'포함' if self.has_config else '없음'}",
            f"• 사냥 기록 세션: {self.hunting_sessions:,}건",
            f"• 육의전 / 상재 시세 기록: {self.market_logs:,}건",
            f"• 사용자 아이템 단가 설정: {self.item_prices:,}종",
            f"• 사통팔달 알림/제외 키워드: {self.shout_keywords:,}개 / {self.shout_exclude_keywords:,}개",
            f"• 맵 · 몬스터 · 아이템 사전: {dict_total:,}건",
        ]
        return "\n".join(parts)


def _read_json_file(path: Path) -> Any | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_json_file(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _safe_read_zip_json(zf: zipfile.ZipFile, member: str) -> Any | None:
    if member not in zf.namelist():
        return None
    info = zf.getinfo(member)
    if ".." in info.filename or info.filename.startswith(("/", "\\")):
        raise ValueError(f"안전하지 않은 백업 파일 경로입니다: {info.filename}")
    raw = zf.read(member).decode("utf-8")
    return json.loads(raw)


def _norm_kw(text: str) -> str:
    return "".join(text.lower().split())


def export_user_data(
    output_path: str | Path,
    *,
    config: AppConfig | None = None,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    db: DatabaseManager | None = None,
    price_book_path: str | Path = DEFAULT_PRICE_BOOK_PATH,
    shout_alerts_path: str | Path = DEFAULT_SHOUT_ALERTS_PATH,
    gersang_dict_path: str | Path = DEFAULT_DICT_PATH,
) -> BackupSummary:
    """Export all user settings, hunting history, prices, shout alerts, and map dict into a ZIP file."""
    out = Path(output_path)
    if out.suffix.lower() != ".zip":
        out = out.with_suffix(".zip")
    out.parent.mkdir(parents=True, exist_ok=True)

    exported_at = datetime.datetime.now().isoformat(timespec="seconds")

    # 1) Config
    cfg_dict: dict[str, Any] | None = None
    if config is not None:
        cfg_dict = config.to_dict()
    else:
        cfg_p = Path(config_path)
        if cfg_p.exists():
            cfg_dict = load_app_config(cfg_p).to_dict()

    # 2) Hunting sessions & market logs
    hunting_sessions = db.export_hunting_sessions() if db is not None else []
    market_logs = db.export_market_logs() if db is not None else []

    # 3) JSON sidecar files
    item_prices_raw = _read_json_file(Path(price_book_path))
    item_prices = item_prices_raw if isinstance(item_prices_raw, dict) else {}

    shout_raw = _read_json_file(Path(shout_alerts_path))
    shout_data = shout_raw if isinstance(shout_raw, dict) else {
        "keywords": [],
        "exclude_keywords": [],
        "sound_enabled": True,
        "toast_enabled": True,
    }

    dict_raw = _read_json_file(Path(gersang_dict_path))
    gersang_dict: dict[str, dict[str, str]] = {"maps": {}, "monsters": {}, "items": {}}
    if isinstance(dict_raw, dict):
        for sec in ("maps", "monsters", "items"):
            sec_val = dict_raw.get(sec)
            if isinstance(sec_val, dict):
                gersang_dict[sec] = {str(k): str(v) for k, v in sec_val.items() if str(v).strip()}

    shout_kws = [str(k) for k in shout_data.get("keywords", []) if str(k).strip()]
    shout_ex = [str(k) for k in shout_data.get("exclude_keywords", []) if str(k).strip()]

    summary = BackupSummary(
        path=out,
        exported_at=exported_at,
        hunting_sessions=len(hunting_sessions),
        market_logs=len(market_logs),
        item_prices=len(item_prices),
        shout_keywords=len(shout_kws),
        shout_exclude_keywords=len(shout_ex),
        dict_maps=len(gersang_dict["maps"]),
        dict_monsters=len(gersang_dict["monsters"]),
        dict_items=len(gersang_dict["items"]),
        has_config=cfg_dict is not None,
    )

    manifest = {
        "app": BACKUP_APP_ID,
        "schema_version": BACKUP_SCHEMA_VERSION,
        "exported_at": exported_at,
        "counts": {
            "hunting_sessions": summary.hunting_sessions,
            "market_logs": summary.market_logs,
            "item_prices": summary.item_prices,
            "shout_keywords": summary.shout_keywords,
            "shout_exclude_keywords": summary.shout_exclude_keywords,
            "dict_maps": summary.dict_maps,
            "dict_monsters": summary.dict_monsters,
            "dict_items": summary.dict_items,
            "has_config": summary.has_config,
        },
    }

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        if cfg_dict is not None:
            zf.writestr("config.json", json.dumps(cfg_dict, ensure_ascii=False, indent=2))
        zf.writestr("hunting_sessions.json", json.dumps(hunting_sessions, ensure_ascii=False, indent=2))
        zf.writestr("market_logs.json", json.dumps(market_logs, ensure_ascii=False, indent=2))
        zf.writestr("item_prices.json", json.dumps(item_prices, ensure_ascii=False, indent=2))
        zf.writestr("shout_alerts.json", json.dumps(shout_data, ensure_ascii=False, indent=2))
        zf.writestr("gersang_dict.json", json.dumps(gersang_dict, ensure_ascii=False, indent=2))

    return summary


def inspect_backup_archive(archive_path: str | Path) -> BackupSummary:
    """Validate a backup ZIP archive and return its summary without modifying local data."""
    arc = Path(archive_path)
    if not arc.exists() or not arc.is_file():
        raise ValueError(f"백업 파일을 찾을 수 없습니다: {arc}")
    if not zipfile.is_zipfile(arc):
        raise ValueError("올바른 ZIP 백업 파일이 아닙니다.")

    with zipfile.ZipFile(arc, "r") as zf:
        manifest = _safe_read_zip_json(zf, "manifest.json")
        if not isinstance(manifest, dict) or manifest.get("app") != BACKUP_APP_ID:
            raise ValueError("Gersang Packet Utility 백업 파일(manifest.json)이 아닙니다.")

        counts = manifest.get("counts", {}) if isinstance(manifest.get("counts"), dict) else {}
        return BackupSummary(
            path=arc,
            exported_at=str(manifest.get("exported_at") or ""),
            hunting_sessions=int(counts.get("hunting_sessions", 0) or 0),
            market_logs=int(counts.get("market_logs", 0) or 0),
            item_prices=int(counts.get("item_prices", 0) or 0),
            shout_keywords=int(counts.get("shout_keywords", 0) or 0),
            shout_exclude_keywords=int(counts.get("shout_exclude_keywords", 0) or 0),
            dict_maps=int(counts.get("dict_maps", 0) or 0),
            dict_monsters=int(counts.get("dict_monsters", 0) or 0),
            dict_items=int(counts.get("dict_items", 0) or 0),
            has_config=bool(counts.get("has_config", "config.json" in zf.namelist())),
        )


def import_user_data(
    archive_path: str | Path,
    *,
    mode: ImportMode = "merge",
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    db: DatabaseManager | None = None,
    price_book_path: str | Path = DEFAULT_PRICE_BOOK_PATH,
    shout_alerts_path: str | Path = DEFAULT_SHOUT_ALERTS_PATH,
    gersang_dict_path: str | Path = DEFAULT_DICT_PATH,
    include_config: bool = True,
    include_hunting: bool = True,
    include_market: bool = True,
    include_prices: bool = True,
    include_shouts: bool = True,
    include_dict: bool = True,
) -> BackupSummary:
    """Restore user data from a backup ZIP archive in `merge` (default) or `overwrite` mode."""
    if mode not in ("merge", "overwrite"):
        raise ValueError(f"지원하지 않는 가져오기 모드입니다: {mode}")

    arc = Path(archive_path)
    meta = inspect_backup_archive(arc)

    imported_config = False
    imported_sessions = 0
    imported_market = 0
    imported_prices = 0
    imported_shout_kws = 0
    imported_shout_ex = 0
    imported_maps = 0
    imported_monsters = 0
    imported_items = 0

    with zipfile.ZipFile(arc, "r") as zf:
        # 1) Config
        if include_config:
            raw_cfg = _safe_read_zip_json(zf, "config.json")
            if isinstance(raw_cfg, dict):
                cfg_p = Path(config_path)
                prev_cfg = load_app_config(cfg_p) if cfg_p.exists() else None
                # Write imported dict temporarily to parse/validate via load_app_config
                merged_raw = dict(raw_cfg)
                if prev_cfg is not None:
                    # Always preserve active db_path so the running SQLite handle stays consistent
                    merged_raw["db_path"] = prev_cfg.db_path
                    if mode == "merge":
                        prev_win_pos = dict(prev_cfg.launcher.saved_window_positions)
                        inc_launcher = merged_raw.get("launcher")
                        if isinstance(inc_launcher, dict):
                            inc_pos = inc_launcher.get("saved_window_positions")
                            if isinstance(inc_pos, dict):
                                prev_win_pos.update(inc_pos)
                            inc_launcher = dict(inc_launcher)
                            inc_launcher["saved_window_positions"] = prev_win_pos
                            merged_raw["launcher"] = inc_launcher
                _write_json_file(cfg_p, merged_raw)
                # Normalize & clamp through load_app_config + save_app_config
                normalized = load_app_config(cfg_p)
                normalized.overlay.click_through = False
                save_app_config(normalized, cfg_p)
                imported_config = True

        # 2) Hunting sessions
        if include_hunting and db is not None:
            raw_sessions = _safe_read_zip_json(zf, "hunting_sessions.json")
            if isinstance(raw_sessions, list):
                if mode == "overwrite":
                    db.clear_hunting_sessions()
                for s in raw_sessions:
                    if not isinstance(s, dict):
                        continue
                    try:
                        db.save_hunting_session(
                            started_at=float(s.get("started_at", 0.0)),
                            ended_at=float(s.get("ended_at", 0.0)),
                            hunting_ground=str(s.get("hunting_ground", "") or "미지정 사냥터"),
                            elapsed_sec=float(s.get("elapsed_sec", 0.0)),
                            battle_count=int(s.get("battle_count", 0)),
                            kill_count=int(s.get("kill_count", 0)),
                            total_exp=int(s.get("total_exp", 0)),
                            exp_per_hour=float(s.get("exp_per_hour", 0.0)),
                            total_gold=int(s.get("total_gold", 0)),
                            total_drop_value=int(s.get("total_drop_value", 0)),
                            total_revenue=int(s.get("total_revenue", 0)),
                            revenue_per_hour=float(s.get("revenue_per_hour", 0.0)),
                            unit_exp=s.get("unit_exp") if isinstance(s.get("unit_exp"), list) else (),
                            drops=s.get("drops") if isinstance(s.get("drops"), list) else (),
                            session_date=str(s.get("session_date") or "") or None,
                            session_uid=str(s.get("session_uid") or ""),
                        )
                        imported_sessions += 1
                    except Exception:
                        continue
                db.deduplicate_hunting_sessions()

        # 3) Market logs
        if include_market and db is not None:
            raw_market = _safe_read_zip_json(zf, "market_logs.json")
            if isinstance(raw_market, list):
                if mode == "overwrite":
                    db.clear_market_logs()
                imported_market = db.import_market_logs(
                    [r for r in raw_market if isinstance(r, dict)],
                    merge=(mode == "merge"),
                )

        # 4) Item price overrides
        if include_prices:
            raw_prices = _safe_read_zip_json(zf, "item_prices.json")
            if isinstance(raw_prices, dict):
                p_path = Path(price_book_path)
                if mode == "merge":
                    cur_prices = _read_json_file(p_path)
                    merged_prices = dict(cur_prices) if isinstance(cur_prices, dict) else {}
                    merged_prices.update(raw_prices)
                else:
                    merged_prices = dict(raw_prices)
                _write_json_file(p_path, merged_prices)
                imported_prices = len(raw_prices)

        # 5) Shout alerts
        if include_shouts:
            raw_shout = _safe_read_zip_json(zf, "shout_alerts.json")
            if isinstance(raw_shout, dict):
                s_path = Path(shout_alerts_path)
                inc_kws = [str(k).strip() for k in raw_shout.get("keywords", []) if str(k).strip()]
                inc_ex = [str(k).strip() for k in raw_shout.get("exclude_keywords", []) if str(k).strip()]
                if mode == "merge":
                    cur_s = _read_json_file(s_path)
                    cur_kws = (
                        [str(k).strip() for k in cur_s.get("keywords", []) if str(k).strip()]
                        if isinstance(cur_s, dict)
                        else []
                    )
                    cur_ex = (
                        [str(k).strip() for k in cur_s.get("exclude_keywords", []) if str(k).strip()]
                        if isinstance(cur_s, dict)
                        else []
                    )
                    merged_kws = list(cur_kws)
                    seen_k = {_norm_kw(k) for k in merged_kws}
                    for k in inc_kws:
                        if _norm_kw(k) not in seen_k:
                            merged_kws.append(k)
                            seen_k.add(_norm_kw(k))
                    merged_ex = list(cur_ex)
                    seen_e = {_norm_kw(k) for k in merged_ex}
                    for k in inc_ex:
                        if _norm_kw(k) not in seen_e:
                            merged_ex.append(k)
                            seen_e.add(_norm_kw(k))
                else:
                    merged_kws = inc_kws
                    merged_ex = inc_ex
                payload = {
                    "keywords": merged_kws,
                    "exclude_keywords": merged_ex,
                    "sound_enabled": bool(raw_shout.get("sound_enabled", True)),
                    "toast_enabled": bool(raw_shout.get("toast_enabled", True)),
                }
                _write_json_file(s_path, payload)
                imported_shout_kws = len(inc_kws)
                imported_shout_ex = len(inc_ex)

        # 6) Gersang map/monster/item dict
        if include_dict:
            raw_dict = _safe_read_zip_json(zf, "gersang_dict.json")
            if isinstance(raw_dict, dict):
                d_path = Path(gersang_dict_path)
                cur_d = _read_json_file(d_path) if mode == "merge" else None
                merged_dict: dict[str, dict[str, str]] = {"maps": {}, "monsters": {}, "items": {}}
                if isinstance(cur_d, dict):
                    for sec in ("maps", "monsters", "items"):
                        if isinstance(cur_d.get(sec), dict):
                            merged_dict[sec] = {str(k): str(v) for k, v in cur_d[sec].items() if str(v).strip()}
                for sec in ("maps", "monsters", "items"):
                    inc_sec = raw_dict.get(sec)
                    if isinstance(inc_sec, dict):
                        cleaned = {str(k): str(v) for k, v in inc_sec.items() if str(v).strip()}
                        merged_dict[sec].update(cleaned)
                        if sec == "maps":
                            imported_maps = len(cleaned)
                        elif sec == "monsters":
                            imported_monsters = len(cleaned)
                        else:
                            imported_items = len(cleaned)
                _write_json_file(d_path, merged_dict)

    return BackupSummary(
        path=arc,
        exported_at=meta.exported_at,
        hunting_sessions=imported_sessions,
        market_logs=imported_market,
        item_prices=imported_prices,
        shout_keywords=imported_shout_kws,
        shout_exclude_keywords=imported_shout_ex,
        dict_maps=imported_maps,
        dict_monsters=imported_monsters,
        dict_items=imported_items,
        has_config=imported_config,
    )
