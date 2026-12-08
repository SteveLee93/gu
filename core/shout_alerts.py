"""Keyword alert manager for Gersang 사통팔달 (world trade shout) messages.

Supports persistent keyword configuration (`data/shout_alerts.json`),
whitespace-insensitive matching, exclude keywords, and spam deduplication.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from core.events import ChatEvent

DEFAULT_SHOUT_ALERTS_PATH = Path(__file__).resolve().parent.parent / "data" / "shout_alerts.json"


def _normalize_text(text: str) -> str:
    return "".join(text.lower().split())


@dataclass(frozen=True, slots=True)
class ShoutAlertMatch:
    """Result when an incoming shout matches one or more user alert keywords."""

    event: ChatEvent
    matched_keywords: tuple[str, ...]
    is_duplicate: bool = False


class ShoutAlertManager:
    """Evaluates incoming shout ChatEvents against user-defined alert keywords."""

    def __init__(
        self,
        path: str | Path = DEFAULT_SHOUT_ALERTS_PATH,
        *,
        dedup_cooldown_sec: float = 30.0,
    ) -> None:
        self._path = Path(path)
        self._dedup_cooldown_sec = dedup_cooldown_sec
        self._keywords: list[str] = []
        self._exclude_keywords: list[str] = []
        self._sound_enabled: bool = True
        self._toast_enabled: bool = True
        self._recent_seen: dict[tuple[str, str], float] = {}
        self.load()

    @property
    def keywords(self) -> list[str]:
        return list(self._keywords)

    @property
    def exclude_keywords(self) -> list[str]:
        return list(self._exclude_keywords)

    @property
    def sound_enabled(self) -> bool:
        return self._sound_enabled

    @sound_enabled.setter
    def sound_enabled(self, value: bool) -> None:
        self._sound_enabled = bool(value)
        self.save()

    @property
    def toast_enabled(self) -> bool:
        return self._toast_enabled

    @toast_enabled.setter
    def toast_enabled(self, value: bool) -> None:
        self._toast_enabled = bool(value)
        self.save()

    def load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:
            return
        kws = raw.get("keywords", [])
        if isinstance(kws, list):
            self._keywords = [str(k).strip() for k in kws if str(k).strip()]
        ex_kws = raw.get("exclude_keywords", [])
        if isinstance(ex_kws, list):
            self._exclude_keywords = [str(k).strip() for k in ex_kws if str(k).strip()]
        self._sound_enabled = bool(raw.get("sound_enabled", True))
        self._toast_enabled = bool(raw.get("toast_enabled", True))

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "keywords": self._keywords,
            "exclude_keywords": self._exclude_keywords,
            "sound_enabled": self._sound_enabled,
            "toast_enabled": self._toast_enabled,
        }
        self._path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def add_keyword(self, keyword: str) -> bool:
        cleaned = keyword.strip()
        if not cleaned:
            return False
        norm = _normalize_text(cleaned)
        if any(_normalize_text(k) == norm for k in self._keywords):
            return False
        self._keywords.append(cleaned)
        self.save()
        return True

    def remove_keyword(self, keyword: str) -> bool:
        norm = _normalize_text(keyword)
        for idx, k in enumerate(self._keywords):
            if _normalize_text(k) == norm:
                self._keywords.pop(idx)
                self.save()
                return True
        return False

    def add_exclude_keyword(self, keyword: str) -> bool:
        cleaned = keyword.strip()
        if not cleaned:
            return False
        norm = _normalize_text(cleaned)
        if any(_normalize_text(k) == norm for k in self._exclude_keywords):
            return False
        self._exclude_keywords.append(cleaned)
        self.save()
        return True

    def remove_exclude_keyword(self, keyword: str) -> bool:
        norm = _normalize_text(keyword)
        for idx, k in enumerate(self._exclude_keywords):
            if _normalize_text(k) == norm:
                self._exclude_keywords.pop(idx)
                self.save()
                return True
        return False

    def evaluate(self, event: ChatEvent, *, now: float | None = None) -> ShoutAlertMatch | None:
        """Check whether `event` is a shout matching registered keywords (and not excluded).

        Returns `ShoutAlertMatch` if matched, or `None` if not a shout, excluded, or no keyword matched.
        """
        if event.channel != "shout" or not self._keywords:
            return None

        haystack = _normalize_text(f"{event.sender_name} {event.message}")
        if any(_normalize_text(ex) in haystack for ex in self._exclude_keywords):
            return None
        matched = tuple(kw for kw in self._keywords if _normalize_text(kw) in haystack)
        if not matched:
            return None

        current = time.time() if now is None else now
        dedup_key = (event.sender_name.strip(), _normalize_text(event.message))
        last_seen = self._recent_seen.get(dedup_key)
        is_dup = last_seen is not None and (current - last_seen) < self._dedup_cooldown_sec
        if not is_dup:
            self._recent_seen[dedup_key] = current

        # Prune old dedup entries periodically
        if len(self._recent_seen) > 300:
            cutoff = current - self._dedup_cooldown_sec
            self._recent_seen = {k: ts for k, ts in self._recent_seen.items() if ts >= cutoff}

        return ShoutAlertMatch(event=event, matched_keywords=matched, is_duplicate=is_dup)
