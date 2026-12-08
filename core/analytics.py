"""In-memory real-time analytics engine for hunting (per-mercenary EXP, earnings, drops) and market."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

SessionState = Literal["idle", "running", "paused", "finished"]

from core.events import (
    BattleStateEvent,
    BazaarEvent,
    BazaarStall,
    CombatEvent,
    DropEvent,
    FieldMapEvent,
    MarketEvent,
    PacketEvent,
    SatietyEvent,
)

if TYPE_CHECKING:
    from core.item_pricing import ItemPriceBook


@dataclass(slots=True)
class UnitExpTracker:
    """Per-unit (main character or mercenary) experience gain tracker."""

    unit_name: str
    level: int = 0
    total_exp: int = 0
    last_gain: int = 0
    current_exp: int = 0
    updates: int = 0


@dataclass(slots=True)
class DropItemCounter:
    item_id: int
    item_name: str
    count: int = 0
    unit_price: int = 0
    total_value: int = 0
    price_source: str = "상재가"
    rarity: str = "normal"


@dataclass(slots=True)
class MarketItemTracker:
    item_id: int
    item_name: str
    latest_price: int
    previous_price: int | None = None
    min_price: int = 0
    max_price: int = 0
    observations: int = 0
    last_action: str = "listing"
    last_seller: str = ""
    last_seen: float = 0.0
    history: deque[tuple[float, int]] = field(default_factory=lambda: deque(maxlen=50))

    @property
    def price_delta(self) -> int:
        if self.previous_price is None:
            return 0
        return self.latest_price - self.previous_price

    @property
    def price_delta_pct(self) -> float:
        if not self.previous_price:
            return 0.0
        return (self.price_delta / self.previous_price) * 100.0


@dataclass(frozen=True, slots=True)
class FieldMapSummary:
    map_id: int
    player_count: int
    total_monsters: int
    monster_counts: tuple[tuple[int, str, int], ...] = ()
    nearby_players: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AnalyticsSnapshot:
    """Thread-safe immutable snapshot consumed by the Overlay UI."""

    is_measuring: bool
    is_afk_paused: bool
    in_battle: bool
    session_started_at: float | None
    elapsed_sec: float
    last_event_at: float | None
    current_satiety: int | None
    field_map: FieldMapSummary | None
    bazaar_map_id: int
    bazaar_stalls: tuple[BazaarStall, ...]
    total_damage: int
    dps: float
    hit_count: int
    crit_count: int
    kill_count: int
    battle_count: int
    total_exp: int
    exp_per_hour: float
    total_gold: int
    total_drop_value: int
    total_revenue: int
    revenue_per_hour: float
    unit_exp: tuple[UnitExpTracker, ...]
    drops: tuple[DropItemCounter, ...]
    market_items: tuple[MarketItemTracker, ...]
    session_state: SessionState = "idle"
    session_uid: str = ""


class SessionAnalytics:
    """Aggregates PacketEvents into live hunting metrics, per-unit EXP, and market statistics."""

    def __init__(
        self,
        *,
        start_measuring: bool = True,
        auto_start_on_battle: bool = False,
        afk_timeout_sec: float = 0.0,
    ) -> None:
        self._lock = threading.Lock()
        self._session_state: SessionState = "running" if start_measuring else "idle"
        self._session_uid: str = uuid.uuid4().hex if start_measuring else ""
        self._is_afk_paused = False
        self._in_battle = False
        self._auto_start_on_battle = auto_start_on_battle
        self._afk_timeout_sec = max(0.0, float(afk_timeout_sec))

        now_ts = time.time()
        self._session_started_at: float | None = now_ts if start_measuring else None
        self._accumulated_sec = 0.0
        self._run_started_at: float | None = now_ts if start_measuring else None
        self._last_event_at: float | None = None
        self._last_combat_activity_at: float | None = now_ts if start_measuring else None
        self._current_satiety: int | None = None
        self._field_map: FieldMapSummary | None = None
        self._bazaar_map_id: int = 0
        self._bazaar_stalls: tuple[BazaarStall, ...] = ()

        self._total_damage = 0
        self._hit_count = 0
        self._crit_count = 0
        self._kill_count = 0
        self._battle_count = 0
        self._total_exp = 0
        self._total_gold = 0
        self._total_drop_value = 0
        self._units: dict[str, UnitExpTracker] = {}
        self._drops: dict[int | str, DropItemCounter] = {}
        self._market: dict[str, MarketItemTracker] = {}

    @property
    def session_state(self) -> SessionState:
        with self._lock:
            return self._session_state

    @property
    def session_uid(self) -> str:
        with self._lock:
            return self._session_uid

    @property
    def is_measuring(self) -> bool:
        with self._lock:
            return self._session_state == "running"

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._session_state == "paused"

    @property
    def is_finished(self) -> bool:
        with self._lock:
            return self._session_state == "finished"

    @property
    def is_afk_paused(self) -> bool:
        with self._lock:
            return self._is_afk_paused

    def configure_automation(
        self,
        *,
        auto_start_on_battle: bool | None = None,
        afk_timeout_sec: float | None = None,
    ) -> None:
        with self._lock:
            if auto_start_on_battle is not None:
                self._auto_start_on_battle = bool(auto_start_on_battle)
            if afk_timeout_sec is not None:
                self._afk_timeout_sec = max(0.0, float(afk_timeout_sec))

    def _clear_hunting_metrics_locked(self) -> None:
        self._accumulated_sec = 0.0
        self._is_afk_paused = False
        self._session_started_at = None
        self._run_started_at = None
        self._last_event_at = None
        self._last_combat_activity_at = None
        self._total_damage = 0
        self._hit_count = 0
        self._crit_count = 0
        self._kill_count = 0
        self._battle_count = 0
        self._total_exp = 0
        self._total_gold = 0
        self._total_drop_value = 0
        self._units.clear()
        self._drops.clear()

    def start_hunting(self, now: float | None = None) -> bool:
        """Start a fresh session (from idle/finished) or resume a paused session.

        Returns True if a brand-new session was started (old finalized stats cleared),
        False if an existing paused/AFK/running session was resumed/kept.
        """
        ts = time.time() if now is None else now
        with self._lock:
            if self._session_state == "finished":
                # Finalized session must NEVER be accumulated into a second time -> reset cleanly!
                self._clear_hunting_metrics_locked()
                self._session_uid = uuid.uuid4().hex
                self._session_started_at = ts
                self._run_started_at = ts
                self._last_combat_activity_at = ts
                self._session_state = "running"
                self._is_afk_paused = False
                return True

            if self._session_state == "idle":
                self._session_uid = uuid.uuid4().hex
                self._session_started_at = ts
                self._run_started_at = ts
                self._last_combat_activity_at = ts
                self._session_state = "running"
                self._is_afk_paused = False
                return True

            if self._session_state == "paused":
                if not self._session_uid:
                    self._session_uid = uuid.uuid4().hex
                if self._session_started_at is None:
                    self._session_started_at = ts
                self._run_started_at = ts
                self._last_combat_activity_at = ts
                self._session_state = "running"
                self._is_afk_paused = False
                return False

            # Already running: if AFK-paused, resume timer
            if self._is_afk_paused:
                self._is_afk_paused = False
                self._run_started_at = ts
                self._last_combat_activity_at = ts
            return False

    def pause_hunting(self, now: float | None = None) -> bool:
        """Manually pause timer and combat/drop accumulation without finalizing/saving the session."""
        ts = time.time() if now is None else now
        with self._lock:
            if self._session_state != "running":
                return False
            if not self._is_afk_paused and self._run_started_at is not None:
                self._accumulated_sec += max(0.0, ts - self._run_started_at)
            self._run_started_at = None
            self._is_afk_paused = False
            self._session_state = "paused"
            return True

    def stop_hunting(self, now: float | None = None) -> bool:
        """Finalize the current hunting session (freeze stats for review; next start begins fresh).

        Returns True if the session transitioned to 'finished' (ready to save ONCE),
        False if already idle or already finished (prevents duplicate saves).
        """
        ts = time.time() if now is None else now
        with self._lock:
            if self._session_state not in ("running", "paused"):
                return False
            if self._session_state == "running" and not self._is_afk_paused and self._run_started_at is not None:
                self._accumulated_sec += max(0.0, ts - self._run_started_at)
            self._run_started_at = None
            self._is_afk_paused = False
            self._session_state = "finished"
            return True

    def check_afk(self, now: float | None = None) -> bool:
        """Auto-pause timer if no combat occurred for `afk_timeout_sec`. Returns True if paused."""
        ts = time.time() if now is None else now
        with self._lock:
            if (
                self._session_state != "running"
                or self._is_afk_paused
                or self._in_battle
                or self._afk_timeout_sec <= 0
                or self._last_combat_activity_at is None
            ):
                return self._is_afk_paused

            idle_sec = ts - self._last_combat_activity_at
            if idle_sec >= self._afk_timeout_sec:
                if self._run_started_at is not None:
                    # Exclude AFK idle time so EXP/h & revenue/h stay accurate
                    effective_end = max(self._run_started_at, self._last_combat_activity_at)
                    self._accumulated_sec += max(0.0, effective_end - self._run_started_at)
                self._run_started_at = None
                self._is_afk_paused = True
                return True
            return False

    def ingest(self, event: PacketEvent, *, price_source: str | None = None) -> None:
        with self._lock:
            if isinstance(event, MarketEvent):
                self._ingest_market_locked(event)
                return

            if isinstance(event, SatietyEvent):
                self._current_satiety = event.satiety
                return

            if isinstance(event, FieldMapEvent):
                self._field_map = FieldMapSummary(
                    map_id=event.map_id,
                    player_count=event.player_count,
                    total_monsters=event.total_monsters,
                    monster_counts=event.monster_counts,
                    nearby_players=event.nearby_players,
                )
                return

            if isinstance(event, BazaarEvent):
                self._bazaar_map_id = event.map_id
                self._bazaar_stalls = event.stalls
                return

            if isinstance(event, BattleStateEvent):
                ev_ts = event.timestamp or time.time()
                self._in_battle = event.in_battle
                if event.in_battle:
                    if self._session_state == "idle" and self._auto_start_on_battle:
                        self._session_uid = uuid.uuid4().hex
                        self._session_state = "running"
                        self._is_afk_paused = False
                        self._session_started_at = ev_ts
                        self._run_started_at = ev_ts
                        self._last_combat_activity_at = ev_ts
                    elif self._session_state == "finished" and self._auto_start_on_battle:
                        # Auto-start after a finalized hunt MUST reset old stats first -> zero duplication!
                        self._clear_hunting_metrics_locked()
                        self._session_uid = uuid.uuid4().hex
                        self._session_state = "running"
                        self._is_afk_paused = False
                        self._session_started_at = ev_ts
                        self._run_started_at = ev_ts
                        self._last_combat_activity_at = ev_ts
                    elif self._session_state == "running" and self._is_afk_paused:
                        self._is_afk_paused = False
                        self._run_started_at = ev_ts
                        self._last_combat_activity_at = ev_ts
                    elif self._session_state == "running":
                        self._last_combat_activity_at = ev_ts
                    # Note: if session_state == "paused" (manual pause), respect user's pause!
                else:
                    if self._session_state == "running":
                        self._last_combat_activity_at = ev_ts
                return

            if self._session_state != "running":
                return

            ev_ts = event.timestamp or time.time()
            if self._is_afk_paused and isinstance(event, (CombatEvent, DropEvent)):
                # Auto-resume immediately if combat/drop arrives while AFK-paused
                self._is_afk_paused = False
                self._run_started_at = ev_ts

            self._last_event_at = ev_ts
            if isinstance(event, (CombatEvent, DropEvent)):
                self._last_combat_activity_at = ev_ts

            if isinstance(event, CombatEvent):
                self._total_damage += event.damage
                self._hit_count += 1
                if event.is_critical:
                    self._crit_count += 1
                if "처치" in event.skill_name and event.exp_gained == 0 and event.gold_gained == 0:
                    self._kill_count += 1
                if "전투경험치" in event.skill_name:
                    self._battle_count += 1

                if event.exp_gained > 0:
                    self._total_exp += event.exp_gained
                    unit_key = event.source_name or "본캐"
                    tracker = self._units.get(unit_key)
                    if tracker is None:
                        tracker = UnitExpTracker(unit_name=unit_key)
                        self._units[unit_key] = tracker
                    tracker.total_exp += event.exp_gained
                    tracker.last_gain = event.exp_gained
                    tracker.updates += 1

                self._total_gold += event.gold_gained

            elif isinstance(event, DropEvent):
                key: int | str = event.item_id if event.item_id > 0 else event.item_name
                src = price_source or ("육의전가" if event.rarity == "market" else "상재가")
                counter = self._drops.get(key)
                if counter is None:
                    counter = DropItemCounter(
                        item_id=event.item_id,
                        item_name=event.item_name,
                        unit_price=event.unit_value,
                        price_source=src,
                        rarity=event.rarity,
                    )
                    self._drops[key] = counter
                else:
                    counter.item_name = event.item_name
                    counter.unit_price = event.unit_value
                    counter.price_source = src
                    counter.rarity = event.rarity
                counter.count += event.quantity
                counter.total_value = counter.count * counter.unit_price
                self._recompute_drop_total_locked()

    def _ingest_market_locked(self, event: MarketEvent) -> None:
        tracker = self._market.get(event.item_name)
        if tracker is None:
            tracker = MarketItemTracker(
                item_id=event.item_id,
                item_name=event.item_name,
                latest_price=event.unit_price,
                previous_price=None,
                min_price=event.unit_price,
                max_price=event.unit_price,
                observations=1,
                last_action=event.market_action,
                last_seller=event.seller_name,
                last_seen=event.timestamp,
            )
            tracker.history.append((event.timestamp, event.unit_price))
            self._market[event.item_name] = tracker
        else:
            tracker.previous_price = tracker.latest_price
            tracker.latest_price = event.unit_price
            tracker.min_price = min(tracker.min_price, event.unit_price)
            tracker.max_price = max(tracker.max_price, event.unit_price)
            tracker.observations += 1
            tracker.last_action = event.market_action
            tracker.last_seller = event.seller_name
            tracker.last_seen = event.timestamp
            tracker.history.append((event.timestamp, event.unit_price))

    def _recompute_drop_total_locked(self) -> None:
        self._total_drop_value = sum(d.total_value for d in self._drops.values())

    def reprice_item(
        self,
        item_id: int,
        *,
        unit_price: int,
        price_source: str,
        new_name: str | None = None,
    ) -> bool:
        """Update price/name for an already-dropped item and recalculate total revenue immediately."""
        with self._lock:
            counter = self._drops.get(item_id)
            if counter is None:
                return False
            counter.unit_price = max(0, int(unit_price))
            counter.price_source = price_source
            if new_name and new_name.strip():
                counter.item_name = new_name.strip()
            counter.total_value = counter.count * counter.unit_price
            self._recompute_drop_total_locked()
            return True

    def reprice_all_from_book(self, price_book: ItemPriceBook) -> None:
        """Re-evaluate all currently dropped items against `price_book`."""
        with self._lock:
            for counter in self._drops.values():
                if counter.item_id <= 0:
                    continue
                unit_price, source = price_book.resolve_price(counter.item_id)
                counter.unit_price = unit_price
                counter.price_source = source
                counter.item_name = price_book.resolve_name(counter.item_id, counter.item_name)
                counter.total_value = counter.count * counter.unit_price
            self._recompute_drop_total_locked()

    def get_market_price_by_item_id(self, item_id: int) -> MarketItemTracker | None:
        """Return live Yuk-ui-jeon market tracker observed for `item_id` (preferring non-shop entries)."""
        if item_id <= 0:
            return None
        with self._lock:
            fallback: MarketItemTracker | None = None
            best: MarketItemTracker | None = None
            for m in self._market.values():
                if m.item_id != item_id:
                    continue
                if m.last_action == "shop":
                    if fallback is None:
                        fallback = m
                    continue
                if best is None or (m.min_price > 0 and (best.min_price <= 0 or m.min_price < best.min_price)):
                    best = m
            return best if best is not None else fallback

    def clear_market(self) -> None:
        """Clear live market tracker observations without disturbing the active hunting session."""
        with self._lock:
            self._market.clear()

    def reset_hunting(self) -> None:
        """Reset hunting session stats (timer, per-unit EXP, earnings, drops) while preserving market."""
        now_ts = time.time()
        with self._lock:
            was_running = self._session_state == "running"
            self._clear_hunting_metrics_locked()
            if was_running:
                self._session_uid = uuid.uuid4().hex
                self._session_started_at = now_ts
                self._run_started_at = now_ts
                self._last_combat_activity_at = now_ts
                self._session_state = "running"
            else:
                self._session_uid = ""
                self._session_state = "idle"

    def reset_all(self) -> None:
        now_ts = time.time()
        with self._lock:
            was_running = self._session_state == "running"
            self._clear_hunting_metrics_locked()
            self._market.clear()
            if was_running:
                self._session_uid = uuid.uuid4().hex
                self._session_started_at = now_ts
                self._run_started_at = now_ts
                self._last_combat_activity_at = now_ts
                self._session_state = "running"
            else:
                self._session_uid = ""
                self._session_state = "idle"

    def snapshot(self, now: float | None = None) -> AnalyticsSnapshot:
        with self._lock:
            current = time.time() if now is None else now
            elapsed = self._accumulated_sec
            is_measuring = self._session_state == "running"
            if is_measuring and not self._is_afk_paused and self._run_started_at is not None:
                elapsed += max(0.0, current - self._run_started_at)
            safe_sec = max(1.0, elapsed)
            hours = safe_sec / 3600.0
            total_revenue = self._total_gold + self._total_drop_value

            units_sorted = tuple(
                sorted(
                    (
                        UnitExpTracker(
                            unit_name=u.unit_name,
                            level=u.level,
                            total_exp=u.total_exp,
                            last_gain=u.last_gain,
                            current_exp=u.current_exp,
                            updates=u.updates,
                        )
                        for u in self._units.values()
                    ),
                    key=lambda u: (0, u.unit_name) if u.unit_name.startswith("[") else (1, -u.total_exp),
                )
            )

            drops_sorted = tuple(
                sorted(
                    (
                        DropItemCounter(
                            item_id=d.item_id,
                            item_name=d.item_name,
                            count=d.count,
                            unit_price=d.unit_price,
                            total_value=d.total_value,
                            price_source=d.price_source,
                            rarity=d.rarity,
                        )
                        for d in self._drops.values()
                    ),
                    key=lambda d: (d.total_value, d.count),
                    reverse=True,
                )
            )
            market_sorted = tuple(
                sorted(
                    (
                        MarketItemTracker(
                            item_id=m.item_id,
                            item_name=m.item_name,
                            latest_price=m.latest_price,
                            previous_price=m.previous_price,
                            min_price=m.min_price,
                            max_price=m.max_price,
                            observations=m.observations,
                            last_action=m.last_action,
                            last_seller=m.last_seller,
                            last_seen=m.last_seen,
                            history=deque(m.history, maxlen=50),
                        )
                        for m in self._market.values()
                    ),
                    key=lambda m: m.last_seen,
                    reverse=True,
                )
            )

            return AnalyticsSnapshot(
                is_measuring=is_measuring,
                is_afk_paused=self._is_afk_paused,
                in_battle=self._in_battle,
                session_started_at=self._session_started_at,
                elapsed_sec=elapsed,
                last_event_at=self._last_event_at,
                current_satiety=self._current_satiety,
                field_map=self._field_map,
                bazaar_map_id=self._bazaar_map_id,
                bazaar_stalls=self._bazaar_stalls,
                total_damage=self._total_damage,
                dps=self._total_damage / safe_sec,
                hit_count=self._hit_count,
                crit_count=self._crit_count,
                kill_count=self._kill_count,
                battle_count=self._battle_count,
                total_exp=self._total_exp,
                exp_per_hour=self._total_exp / hours,
                total_gold=self._total_gold,
                total_drop_value=self._total_drop_value,
                total_revenue=total_revenue,
                revenue_per_hour=total_revenue / hours,
                unit_exp=units_sorted,
                drops=drops_sorted,
                market_items=market_sorted,
                session_state=self._session_state,
                session_uid=self._session_uid,
            )
