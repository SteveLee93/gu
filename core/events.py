"""Standardized internal event models produced by packet parsers.

All parsers (mock or real game-specific implementations) translate raw binary
frames into these immutable dataclasses so analytics, SQLite storage, and the
PyQt6 overlay remain decoupled from protocol details.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Literal, TypeAlias

from core.reassembler import Direction

EventKind: TypeAlias = Literal[
    "combat",
    "drop",
    "market",
    "chat",
    "battle_state",
    "satiety",
    "field_map",
    "field_radar",
    "bazaar",
    "unknown",
]
MarketAction: TypeAlias = Literal["listing", "sold", "buy_order", "shop"]
ItemRarity: TypeAlias = Literal["normal", "rare", "epic", "legendary"]


@dataclass(frozen=True, slots=True, kw_only=True)
class BaseEvent:
    """Common metadata shared by all parsed application events."""

    timestamp: float
    opcode: int
    direction: Direction = "UNKNOWN"

    @property
    def event_type(self) -> EventKind:
        return "unknown"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["event_type"] = self.event_type
        return data

    def summary(self) -> str:
        return f"[{self.event_type.upper()}] opcode=0x{self.opcode:04X} ({self.direction})"


@dataclass(frozen=True, slots=True, kw_only=True)
class CombatEvent(BaseEvent):
    """Combat hit, kill reward, experience, and gold gain event."""

    damage: int = 0
    exp_gained: int = 0
    gold_gained: int = 0
    is_critical: bool = False
    source_name: str = ""
    target_name: str = ""
    skill_name: str = ""

    @property
    def event_type(self) -> EventKind:
        return "combat"

    def summary(self) -> str:
        crit = " CRIT!" if self.is_critical else ""
        skill = f" ({self.skill_name})" if self.skill_name else ""
        parts = [f"dmg={self.damage:,}{crit}"]
        if self.exp_gained:
            parts.append(f"exp=+{self.exp_gained:,}")
        if self.gold_gained:
            parts.append(f"gold=+{self.gold_gained:,}")
        actor = f"{self.source_name or '?'} -> {self.target_name or '?'}{skill}"
        return f"[COMBAT] {actor} | {', '.join(parts)}"


@dataclass(frozen=True, slots=True, kw_only=True)
class DropEvent(BaseEvent):
    """Item drop event observed during hunting."""

    item_id: int
    item_name: str
    quantity: int = 1
    unit_value: int = 0
    monster_name: str = ""
    rarity: ItemRarity = "normal"

    @property
    def event_type(self) -> EventKind:
        return "drop"

    @property
    def total_value(self) -> int:
        return self.unit_value * self.quantity

    def summary(self) -> str:
        mob = f" from {self.monster_name}" if self.monster_name else ""
        val = f" (est. {self.total_value:,}냥)" if self.total_value else ""
        return f"[DROP:{self.rarity.upper()}] {self.item_name} x{self.quantity}{mob}{val}"


@dataclass(frozen=True, slots=True, kw_only=True)
class MarketEvent(BaseEvent):
    """Market price / trade listing observation for an item."""

    item_id: int
    item_name: str
    unit_price: int
    quantity: int = 1
    seller_name: str = ""
    market_action: MarketAction = "listing"
    server_name: str = ""

    @property
    def event_type(self) -> EventKind:
        return "market"

    @property
    def total_price(self) -> int:
        return self.unit_price * self.quantity

    def summary(self) -> str:
        seller = f" by {self.seller_name}" if self.seller_name else ""
        return (
            f"[MARKET:{self.market_action.upper()}] {self.item_name} "
            f"{self.unit_price:,}냥 x{self.quantity}{seller}"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ChatEvent(BaseEvent):
    """In-game chat or trade shout message (e.g., Gersang port 4011)."""

    channel: Literal["normal", "shout", "system"] = "normal"
    sender_id: int = 0
    sender_name: str = ""
    message: str = ""

    @property
    def event_type(self) -> EventKind:
        return "chat"

    def summary(self) -> str:
        tag = "사통팔달" if self.channel == "shout" else "채팅"
        return f"[{tag}] {self.sender_name}: {self.message}"


@dataclass(frozen=True, slots=True, kw_only=True)
class BattleStateEvent(BaseEvent):
    """Signals transition into or out of tactical combat (e.g., for auto mouse clip)."""

    in_battle: bool
    reason: str = ""

    @property
    def event_type(self) -> EventKind:
        return "battle_state"

    def summary(self) -> str:
        state = "전투 진입" if self.in_battle else "전투 종료"
        detail = f" ({self.reason})" if self.reason else ""
        return f"[BATTLE] {state}{detail}"


@dataclass(frozen=True, slots=True, kw_only=True)
class SatietyEvent(BaseEvent):
    """Real-time character satiety (포만감) update from 0x1772 or 0x0FA4."""

    satiety: int
    max_satiety: int = 0

    @property
    def event_type(self) -> EventKind:
        return "satiety"

    def summary(self) -> str:
        return f"[SATIETY] 포만감={self.satiety:,}"


@dataclass(frozen=True, slots=True, kw_only=True)
class FieldMapEvent(BaseEvent):
    """Live field map census: nearby player count and visible monsters before battle."""

    map_id: int
    player_count: int
    total_monsters: int
    monster_counts: tuple[tuple[int, str, int], ...] = ()  # (kind_id, display_name, count)
    nearby_players: tuple[str, ...] = ()

    @property
    def event_type(self) -> EventKind:
        return "field_map"

    def summary(self) -> str:
        return (
            f"[MAP#{self.map_id}] 유저 {self.player_count}명 · "
            f"몬스터 {self.total_monsters}마리 ({len(self.monster_counts)}종)"
        )


@dataclass(frozen=True, slots=True)
class FieldEntity:
    """One live monster or player tracked on the field map (0x03F8 / 0x03F9 / 0x03EE / 0x044C)."""

    eid: int
    kind: int
    name: str
    x: int
    y: int
    in_battle: bool = False
    spawned_at: float = 0.0
    is_player: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class FieldRadarEvent(BaseEvent):
    """Real-time field positions & battle status for attackable-monster click-through overlay."""

    map_id: int
    self_eid: int = 0
    self_x: int | None = None
    self_y: int | None = None
    in_battle: bool = False
    last_hunted_kind: int = 0
    last_hunted_name: str = ""
    monsters: tuple[FieldEntity, ...] = ()
    players: tuple[FieldEntity, ...] = ()

    @property
    def event_type(self) -> EventKind:
        return "field_radar"

    def summary(self) -> str:
        avail = sum(1 for m in self.monsters if not m.in_battle)
        busy = len(self.monsters) - avail
        pos = f"({self.self_x},{self.self_y})" if self.self_x is not None else "(?)"
        return f"[RADAR MAP#{self.map_id}] 내위치={pos} · 전투가능 {avail} · 전투중 {busy}"


@dataclass(frozen=True, slots=True)
class BazaarStallItem:
    """One item or mercenary slot listed in a private bazaar stall (저잣거리 좌판)."""

    kind: Literal["item", "merc"]
    slot: int
    item_id: int
    item_name: str
    level: int = 0


@dataclass(frozen=True, slots=True)
class BazaarStall:
    """One player's private buy/sell stall on a bazaar map (e.g., map #2 저잣거리)."""

    entity_id: int
    seller_name: str
    pos_x: int
    pos_y: int
    shop_type: Literal["buy", "sell"]
    items: tuple[BazaarStallItem, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class BazaarEvent(BaseEvent):
    """Live snapshot of private buy/sell stalls visible in 저잣거리 (0x0407 / 0x03F9)."""

    map_id: int
    stalls: tuple[BazaarStall, ...] = ()

    @property
    def event_type(self) -> EventKind:
        return "bazaar"

    def summary(self) -> str:
        buy_n = sum(1 for s in self.stalls if s.shop_type == "buy")
        sell_n = sum(1 for s in self.stalls if s.shop_type == "sell")
        return f"[BAZAAR MAP#{self.map_id}] 좌판 {len(self.stalls)}개 (판매 {sell_n} · 구매 {buy_n})"


@dataclass(frozen=True, slots=True, kw_only=True)
class UnknownPacketEvent(BaseEvent):
    """Diagnostic event emitted for unrecognized opcodes during reverse-engineering."""

    raw_length: int
    payload_preview: bytes = b""

    @property
    def event_type(self) -> EventKind:
        return "unknown"

    def summary(self) -> str:
        hex_preview = self.payload_preview[:16].hex(" ").upper()
        return (
            f"[UNKNOWN] opcode=0x{self.opcode:04X} ({self.direction}) "
            f"len={self.raw_length} preview={hex_preview}"
        )


PacketEvent: TypeAlias = (
    CombatEvent
    | DropEvent
    | MarketEvent
    | ChatEvent
    | BattleStateEvent
    | SatietyEvent
    | FieldMapEvent
    | FieldRadarEvent
    | BazaarEvent
    | UnknownPacketEvent
)
