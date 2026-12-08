"""Block-offset anchor matcher mapping Gersang packet item_ids to OnlineText.csv entries.

In Gersang's `OnlineText.csv`, each game patch adds a block of `N` consecutive item
names immediately followed by `N` consecutive item descriptions, while the packet
`item_id`s for that same patch are also consecutive integers.

Therefore, once a single anchor item `(item_id, item_name)` in a patch block is
known (for example, `7077 -> "부서진 팔찌"` at `TextIndex 18270`, offset `+11,193`),
this module detects the exact contiguous item-name block around `TextIndex` and
automatically resolves all neighboring `item_id`s in that block (`7074..7086`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

DEFAULT_ONLINE_TEXT_PATH = Path(__file__).resolve().parent.parent / "data" / "online_text_index.json"

_DESC_BAD_SUBSTRINGS = (
    "%s",
    "%d",
    "%g",
    "%u",
    "\\n",
    "\n",
    "..",
    "습니다",
    "입니다",
    "하세요",
    "바랍니다",
    "위치)",
    "한다.",
    "된다.",
    "있다.",
    "없다.",
    "느껴진다",
    "아끼던",
    "이기지 못해",
    "분리된",
    "타고 다니는",
    "묻어 있는",
)
_ITEM_NAME_RE = re.compile(r"^[가-힣A-Za-z0-9\(\)\[\]\+\-\·\s\u4e00-\u9fff]{2,22}$")


def is_likely_item_name(text: str) -> bool:
    """Return True if `text` looks like a concise Korean item name (not a description/NPC/UI line)."""
    s = text.strip()
    if not (2 <= len(s) <= 22):
        return False
    # NPC names in OnlineText commonly contain underscore (e.g. "감시자_아리안")
    if "_" in s or s.endswith("."):
        return False
    if any(bad in s for bad in _DESC_BAD_SUBSTRINGS):
        return False
    if not any("\uac00" <= ch <= "\ud7a3" for ch in s):
        return False
    return bool(_ITEM_NAME_RE.match(s))


def _shares_core_token(name_text: str, desc_text: str) -> bool:
    """Return True if a candidate description repeats a 2+ char Korean noun from `name_text`."""
    tokens = re.findall(r"[가-힣]{2,}", name_text)
    if not tokens:
        return False
    # Check meaningful tokens (ignore generic prefixes like 부서진/끊어진/깨진)
    generic = {"부서진", "끊어진", "깨진", "낡은", "오래된"}
    core = [t for t in tokens if t not in generic] or tokens
    return any(tok in desc_text for tok in core)


class OnlineTextAnchorMatcher:
    """Resolves contiguous patch-block item names using `data/online_text_index.json`."""

    def __init__(self, index_path: str | Path = DEFAULT_ONLINE_TEXT_PATH) -> None:
        self._path = Path(index_path)
        self._id_to_text: dict[int, str] = {}
        self._text_to_ids: dict[str, list[int]] = {}
        self._load()

    @property
    def entry_count(self) -> int:
        return len(self._id_to_text)

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        for k, v in raw.items():
            try:
                tid = int(k)
            except (TypeError, ValueError):
                continue
            txt = str(v).strip()
            if not txt:
                continue
            self._id_to_text[tid] = txt
            self._text_to_ids.setdefault(txt, []).append(tid)
        for ids in self._text_to_ids.values():
            ids.sort()

    def find_anchor_text_id(self, item_name: str, *, preferred_item_id: int = 0) -> int | None:
        """Locate the best `TextIndex` for `item_name`, preferring item-name blocks over descriptions."""
        cleaned = item_name.strip()
        if not cleaned:
            return None
        candidates = self._text_to_ids.get(cleaned)
        if not candidates:
            return None
        if len(candidates) == 1:
            return candidates[0]

        # Score candidates: prefer ones whose immediate neighbors are concise item names
        # and (if known) whose TextIndex >= preferred_item_id.
        best_tid = candidates[0]
        best_score = -10**9
        for tid in candidates:
            score = 0
            for d in (-2, -1, 1, 2):
                nb = self._id_to_text.get(tid + d, "")
                if is_likely_item_name(nb):
                    score += 10
            if preferred_item_id > 0 and tid >= preferred_item_id:
                score += 5
            if score > best_score:
                best_score = score
                best_tid = tid
        return best_tid

    def _detect_paired_block_end(self, start_tid: int, raw_end_tid: int) -> int:
        """Detect Gersang's `[N names][N descriptions]` boundary if descriptions look short too.

        Example: `18267..18279` (13 names) followed by `18280..18292` (13 descriptions).
        Even if one description is short (e.g., identical to the name), checking the
        paired name/description alignment trims `end_tid` right before the first description.
        """
        # Try candidate block lengths N where `start_tid + N` begins matching descriptions
        max_n = min(40, raw_end_tid - start_tid + 1)
        for n in range(3, max_n + 1):
            desc_start = start_tid + n
            matches = 0
            checked = 0
            for k in range(min(n, 6)):
                nm = self._id_to_text.get(start_tid + k, "")
                ds = self._id_to_text.get(desc_start + k, "")
                if not nm or not ds:
                    break
                checked += 1
                if _shares_core_token(nm, ds):
                    matches += 1
            if checked >= 3 and matches >= max(3, checked - 1):
                # Confirm the first entry at desc_start isn't itself a pure different name
                first_desc = self._id_to_text.get(desc_start, "")
                if not is_likely_item_name(first_desc) or _shares_core_token(
                    self._id_to_text.get(start_tid, ""), first_desc
                ):
                    return start_tid + n - 1
        return raw_end_tid

    def propagate_from_anchor(
        self,
        item_id: int,
        item_name: str,
        *,
        max_radius: int = 25,
    ) -> dict[int, str]:
        """Given one verified `(item_id, item_name)`, return all sibling `{item_id: name}` in its block."""
        if item_id <= 0 or not self._id_to_text:
            return {}
        anchor_tid = self.find_anchor_text_id(item_name, preferred_item_id=item_id)
        if anchor_tid is None:
            return {}

        offset = anchor_tid - item_id

        # Walk backward through contiguous valid item names
        start_tid = anchor_tid
        while (anchor_tid - start_tid) < max_radius:
            prev_txt = self._id_to_text.get(start_tid - 1, "")
            if not is_likely_item_name(prev_txt):
                break
            start_tid -= 1

        # Walk forward through contiguous valid item names
        end_tid = anchor_tid
        while (end_tid - anchor_tid) < max_radius:
            next_txt = self._id_to_text.get(end_tid + 1, "")
            if not is_likely_item_name(next_txt):
                break
            end_tid += 1

        # Refine boundary using Gersang's `[N names][N descriptions]` paired block rule
        end_tid = min(end_tid, self._detect_paired_block_end(start_tid, end_tid))
        if end_tid < anchor_tid:
            end_tid = anchor_tid

        result: dict[int, str] = {}
        for tid in range(start_tid, end_tid + 1):
            mapped_id = tid - offset
            if mapped_id > 0:
                result[mapped_id] = self._id_to_text[tid]
        return result


_DEFAULT_MATCHER: OnlineTextAnchorMatcher | None = None


def get_default_anchor_matcher() -> OnlineTextAnchorMatcher:
    global _DEFAULT_MATCHER
    if _DEFAULT_MATCHER is None:
        _DEFAULT_MATCHER = OnlineTextAnchorMatcher()
    return _DEFAULT_MATCHER
