"""Real Gersang (거상) passive packet parser plugin (12-mercenary EXP, drops, & Yuk-ui-jeon).

Supports both observed server channels on 211.233.83.98:
1. Chat / Auxiliary Server (port 4011):
   - Wire format: `[u16 LE total_len][u16 LE opcode][body...]`
   - C2S 0x0001: Character registration (captures player name)
   - S2C 0x000C: Normal chat (CP949)
   - S2C 0x000E: Trade shout / 사통팔달 (CP949 + optional MarketEvent price extraction)
2. Main World / Battle Server (port 8000):
   - S2C (plaintext): `[u16 LE total_len][u8 flag=0x00][u32 LE opcode][body...]`
     - 0x03EE (1006): World entity movement broadcast (high-frequency noise)
     - 0x03F0 (1008): Battle start snapshot (captures all 12 unit kinds, CP949 names, & pre-battle EXP)
     - 0x044D / 0x044E: Battle start (12 unit kind IDs & enemy kind IDs)
     - 0x0FA4 (4004): Post-battle return (ZigZag Varint exact level & EXP for all 1..12 units!)
     - 0x2777 (10103): Post-battle drop & gold reward (`item_id`, `quantity`, `gold`)
     - 0x321F (12831): Yuk-ui-jeon (육의전) live auction listings (48-byte records)
     - 0x2711 (10001): In-game calendar clock (year, month, day, hour)
   - C2S (17-byte XOR `gerAksang54876321` + internal masks `0x07F0` / `0x07FD`):
     - Sub-tag 0x2043 (8259): Per-monster kill counter
"""

from __future__ import annotations

import json
import logging
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Callable, ClassVar

from core.events import (
    BattleStateEvent,
    BazaarEvent,
    BazaarStall,
    BazaarStallItem,
    ChatEvent,
    CombatEvent,
    DropEvent,
    FieldEntity,
    FieldMapEvent,
    FieldRadarEvent,
    MarketEvent,
    PacketEvent,
    SatietyEvent,
    UnknownPacketEvent,
)
from core.item_pricing import DEFAULT_PRICE_BOOK_PATH, ItemPriceBook
from core.parser.base import (
    BaseParser,
    BinaryReader,
    PacketParseError,
    default_parser_registry,
)
from core.reassembler import FrameExtractor, LengthPrefixedFramer, ReassembledFrame
from core.village_prices import DEFAULT_GAME_DIR, VillagePriceCatalog

logger = logging.getLogger(__name__)

# Repeating 17-byte XOR key observed on port 8000 C2S battle frames
_C2S_XOR_KEY = b"gerAksang54876321"

# Verified internal XOR masks inside decoded C2S 0x2043 battle kill records
_MASK_PLAYER = 0x07F0
_MASK_MONSTER = 0x07FD

# Port 4011 opcodes
CHAT_OP_REGISTER = 0x0001
CHAT_OP_NORMAL = 0x000C
CHAT_OP_SHOUT = 0x000E

# Port 8000 S2C opcodes
WORLD_OP_MOVE = 0x03EE
WORLD_OP_BATTLE_INIT_ARMY = 0x03F0
WORLD_OP_FIELD_BULK = 0x03F8  # 1016: 맵 진입/이동 시 주변 엔티티 벌크 스폰/디스폰
WORLD_OP_FIELD_SPAWN = 0x03F9  # 1017: 필드 유저(<0x8000) / 몬스터(>=0x8000) 등장
WORLD_OP_FIELD_DESPAWN = 0x03FA  # 1018: 필드 엔티티 이탈/소멸
WORLD_OP_PLAYER_INFO = 0x03FD  # 1021: 주변 유저 닉네임 및 상단명
WORLD_OP_MAP_ENTER_SNAPSHOT = 0x0407  # 1031: 맵/저잣거리 진입 시 주변 유저 및 좌판 일괄 스냅샷
WORLD_OP_BATTLE_STATE = 0x044C
WORLD_OP_BATTLE_START_PLAYER = 0x044D
WORLD_OP_BATTLE_START_ENEMY = 0x044E
WORLD_OP_BATTLE_RETURN = 0x0FA4
WORLD_OP_SATIETY_UPDATE = 0x1772  # 포만감(만복도) 갱신 (gold 아님)
WORLD_OP_WORLD_SHOUT = 0x1F82  # 8066: 월드 사통팔달 (20B 닉네임 + 1B 플래그 + CP949 메시지)
WORLD_OP_GAME_CLOCK = 0x2711
WORLD_OP_BATTLE_DROP_REWARD = 0x2777  # 10103: 전투 드랍 아이템 & 보상
WORLD_OP_KILL_PROGRESS = 0x2787
WORLD_OP_BATTLE_END = 0x308C
WORLD_OP_SHOP_BUY_RESP = 0x31CE  # 12750: 마을 상점 아이템 구매 응답 (보유 금전 갱신)
WORLD_OP_SHOP_SELL_RESP = 0x31D0  # 12752: 마을 상점 아이템 판매(상재) 정산 응답
WORLD_OP_MARKET_LISTINGS = 0x321F  # 12831: 육의전 매물 목록 응답
WORLD_OP_BATTLE_SCORE = 0x32DF

# Port 8000 C2S decrypted record tags
C2S_BATTLE_KILL_TAG = 0x2043  # 8259
C2S_SHOP_SELL_TAG = 0x31CF  # 12751: 마을 상점 아이템 판매(상재) 요청 [u32 op][u32 item_id][u32 qty]

DEFAULT_DICT_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "gersang_dict.json"

# Detect Korean market price mentions in trade shouts (e.g., "봉인의돌 1.8억 팝니다")
_SHOUT_PRICE_RE = re.compile(
    r"(?P<item>[가-힣A-Za-z0-9]{2,16})\s+(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>억|만|천)?\s*(?P<act>팝|팔|삽|사|매입|판매)"
)
_VALID_NAME_RE = re.compile(r"^[가-힣A-Za-z0-9_\-\s<>]{2,20}$")


def read_zigzag_varint(buf: bytes, offset: int) -> tuple[int, int]:
    """Decode one signed ZigZag LEB128 varint starting at `offset`."""
    val = 0
    shift = 0
    end = len(buf)
    while offset < end and shift <= 70:
        b = buf[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    signed = (val >> 1) ^ -(val & 1)
    return signed, offset


def encode_zigzag_varint(value: int) -> bytes:
    """Encode a signed integer into ZigZag LEB128 bytes (used for tests & scanning)."""
    u = (value << 1) ^ (value >> 63)
    out = bytearray()
    while True:
        byte = u & 0x7F
        u >>= 7
        if u:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_c2s_body(frame_payload: bytes) -> bytes:
    """XOR-decode port 8000 C2S frame body (`bytes[3:-1]`) with the 17-byte static key."""
    if len(frame_payload) <= 4:
        return b""
    body = frame_payload[3:-1]
    key_len = len(_C2S_XOR_KEY)
    return bytes(b ^ _C2S_XOR_KEY[i % key_len] for i, b in enumerate(body))


def is_gersang_movement_frame(frame: ReassembledFrame) -> bool:
    """Return True if `frame` is a high-frequency S2C 0x03EE movement broadcast on port 8000."""
    if frame.protocol != "TCP" or len(frame.payload) < 7:
        return False
    if frame.stream_key.src_port != 8000:
        return False
    return frame.payload[2] == 0x00 and int.from_bytes(frame.payload[3:7], "little") == WORLD_OP_MOVE


class GersangParser(BaseParser):
    """Live passive parser for Gersang (거상) TCP streams (ports 4011 & 8000)."""

    CHAT_PORT: ClassVar[int] = 4011
    WORLD_PORT: ClassVar[int] = 8000

    def __init__(
        self,
        dict_path: str | Path = DEFAULT_DICT_PATH,
        game_dir: str | Path = DEFAULT_GAME_DIR,
        market_price_lookup: Callable[[int], int] | None = None,
        price_book: ItemPriceBook | None = None,
    ) -> None:
        super().__init__()
        self._player_name: str = "본캐"
        self._player_level: int = 0
        self._last_login_info: tuple[str, float] | None = None
        self._unit_kinds: list[int] = [0] * 12
        self._unit_names: dict[int, str] = {}
        self._unit_levels: dict[int, int] = {}
        self._unit_last_exp: dict[int, int] = {}
        self._current_enemy_id: int = 0
        self._in_battle: bool = False
        self._battle_kills: int = 0
        self._last_clock: tuple[int, int, int, int] | None = None
        self._last_satiety: int | None = None
        self._player_gold: int | None = None
        self._pending_shop_sell: tuple[int, int, float] | None = None  # (item_id, qty, ts)

        # Live field map entity census, coordinates & battle states (0x03EE / 0x03F8 / 0x03F9 / 0x03FA / 0x03FD / 0x0407 / 0x044C)
        self._current_map_id: int = 0
        self._self_entity_id: int = 0
        self._self_pos: tuple[int, int] | None = None
        self._last_hunted_kind: int = 0
        self._awaiting_engaged_field_kind: bool = False
        self._battle_start_ts: float = 0.0
        self._field_players: dict[int, int] = {}  # entity_id (<0x8000) -> kind
        self._field_monsters: dict[int, int] = {}  # entity_id (>=0x8000) -> kind
        self._field_monster_pos: dict[int, tuple[int, int]] = {}  # eid -> (x, y)
        self._field_monster_spawn_ts: dict[int, float] = {}  # eid -> timestamp
        self._field_player_pos: dict[int, tuple[int, int]] = {}  # eid -> (x, y)
        self._field_in_battle_eids: set[int] = set()  # eids currently marked in-battle via 0x044C
        self._field_player_names: dict[int, str] = {}  # entity_id -> CP949 nickname
        self._bazaar_stalls: dict[int, BazaarStall] = {}  # entity_id -> BazaarStall
        self._last_map_signature: tuple[int, int, int, tuple[tuple[int, int], ...]] | None = None

        self._monster_names: dict[int, str] = {}
        self._item_names: dict[int, str] = {}
        self._live_market_prices: dict[int, int] = {}
        self._market_price_lookup = market_price_lookup
        self._village_prices = VillagePriceCatalog.from_game_dir(game_dir)
        self._price_book = price_book or ItemPriceBook(
            path=DEFAULT_PRICE_BOOK_PATH,
            village_catalog=self._village_prices,
        )

        self._load_dictionary(Path(dict_path))
        self._register_handlers()

    @property
    def price_book(self) -> ItemPriceBook:
        return self._price_book

    def _load_dictionary(self, path: Path) -> None:
        if not path.exists():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            for k, v in raw.get("monsters", {}).items():
                self._monster_names[int(k)] = str(v)
            for k, v in raw.get("items", {}).items():
                self._item_names[int(k)] = str(v)
        except Exception as exc:
            logger.warning("Failed to load Gersang dictionary %s: %s", path, exc)

    @property
    def village_prices(self) -> VillagePriceCatalog:
        return self._village_prices

    @property
    def name(self) -> str:
        return "gersang"

    @property
    def player_name(self) -> str:
        return self._player_name

    @property
    def player_level(self) -> int:
        return self._player_level

    @property
    def last_login_info(self) -> tuple[str, float] | None:
        return self._last_login_info

    @property
    def unit_names(self) -> dict[int, str]:
        return dict(self._unit_names)

    @property
    def last_clock(self) -> tuple[int, int, int, int] | None:
        return self._last_clock

    def resolve_monster_name(self, monster_id: int) -> str:
        if monster_id in self._monster_names:
            return self._monster_names[monster_id]
        return f"MON#{monster_id}" if monster_id else "전투몬스터"

    def resolve_item_name(self, item_id: int) -> str:
        fallback = self._item_names.get(item_id, f"ITEM#{item_id}")
        return self._price_book.resolve_name(item_id, fallback=fallback)

    def resolve_shop_sell_price(self, item_id: int) -> int:
        """Return highest cached NPC village shop (상재) sell price for `item_id`."""
        return self._price_book.get_shop_price(item_id)

    def resolve_best_item_value(self, item_id: int) -> int:
        """Resolve item value strictly by user rule: custom 육의전가 if set, else 상재가."""
        price, _source = self._price_book.resolve_price(item_id)
        return price

    def _unit_display_label(self, slot: int, level: int | None = None) -> str:
        base_name = self._unit_names.get(slot) or (
            self._player_name if slot == 0 else f"용병{slot}"
        )
        lv = level if level is not None else self._unit_levels.get(slot, 0)
        lv_part = f" (Lv.{lv})" if lv > 0 else ""
        return f"[{slot:02d}] {base_name}{lv_part}"

    def preferred_framer(self) -> FrameExtractor:
        return LengthPrefixedFramer(
            header_size=2,
            byteorder="little",
            includes_header=True,
            max_frame_size=65536,
        )

    def _is_chat_port(self, frame: ReassembledFrame) -> bool:
        return (
            frame.stream_key.src_port == self.CHAT_PORT
            or frame.stream_key.dst_port == self.CHAT_PORT
        )

    def extract_opcode_and_body(self, frame: ReassembledFrame) -> tuple[int, bytes]:
        data = frame.payload
        if len(data) < 4:
            raise PacketParseError(f"거상 프레임이 너무 짧습니다 ({len(data)} bytes)")

        declared_len = int.from_bytes(data[0:2], "little")
        if declared_len != len(data):
            raise PacketParseError(
                f"거상 길이 헤더 불일치: declared={declared_len}, actual={len(data)}"
            )

        # Port 4011 (Chat/Aux server): [u16 len][u16 opcode][body]
        if self._is_chat_port(frame):
            opcode = int.from_bytes(data[2:4], "little")
            return 0x40110000 | opcode, data[4:]

        # Port 8000 (Main World server)
        if frame.direction == "C2S" or frame.stream_key.dst_port == self.WORLD_PORT:
            decoded = decode_c2s_body(data)
            return 0x8000C250, decoded

        if len(data) < 7:
            raise PacketParseError(f"월드 서버 S2C 헤더 부족 ({len(data)} bytes)")
        flag = data[2]
        if flag != 0x00:
            raise PacketParseError(f"미지원 월드 S2C 플래그: 0x{flag:02X}")
        opcode = int.from_bytes(data[3:7], "little")
        return opcode, data[7:]

    def _register_handlers(self) -> None:
        # Port 4011 handlers
        self.registry.register_handler(0x40110000 | CHAT_OP_REGISTER, self._handle_chat_register)
        self.registry.register_handler(0x40110000 | CHAT_OP_NORMAL, self._handle_chat_message)
        self.registry.register_handler(0x40110000 | CHAT_OP_SHOUT, self._handle_shout_message)

        # Port 8000 S2C handlers
        self.registry.register_handler(WORLD_OP_MOVE, self._handle_field_move)
        self.registry.register_handler(WORLD_OP_SATIETY_UPDATE, self._handle_satiety_update)
        self.registry.register_handler(WORLD_OP_FIELD_BULK, self._handle_field_bulk)
        self.registry.register_handler(WORLD_OP_FIELD_SPAWN, self._handle_field_spawn)
        self.registry.register_handler(WORLD_OP_FIELD_DESPAWN, self._handle_field_despawn)
        self.registry.register_handler(WORLD_OP_PLAYER_INFO, self._handle_player_info)
        self.registry.register_handler(WORLD_OP_MAP_ENTER_SNAPSHOT, self._handle_map_enter_snapshot)
        self.registry.register_handler(WORLD_OP_BATTLE_STATE, self._handle_field_battle_state)
        self.registry.register_handler(WORLD_OP_BATTLE_START_PLAYER, self._handle_battle_start_player)
        self.registry.register_handler(WORLD_OP_BATTLE_START_ENEMY, self._handle_battle_start_enemy)
        self.registry.register_handler(WORLD_OP_BATTLE_INIT_ARMY, self._handle_battle_init_army)
        self.registry.register_handler(WORLD_OP_BATTLE_DROP_REWARD, self._handle_battle_drop_reward)
        self.registry.register_handler(WORLD_OP_BATTLE_END, self._handle_battle_end)
        self.registry.register_handler(WORLD_OP_BATTLE_RETURN, self._handle_battle_return)
        self.registry.register_handler(WORLD_OP_WORLD_SHOUT, self._handle_world_shout)
        self.registry.register_handler(WORLD_OP_GAME_CLOCK, self._handle_game_clock)
        self.registry.register_handler(WORLD_OP_SHOP_BUY_RESP, self._handle_shop_buy_resp)
        self.registry.register_handler(WORLD_OP_SHOP_SELL_RESP, self._handle_shop_sell_resp)
        self.registry.register_handler(WORLD_OP_MARKET_LISTINGS, self._handle_market_listings)

        # Port 8000 C2S battle report handler
        self.registry.register_handler(0x8000C250, self._handle_c2s_world_frame)

    def _handle_ignore_noise(self, frame: ReassembledFrame, body: bytes) -> None:
        return None

    def _handle_satiety_update(self, frame: ReassembledFrame, body: bytes) -> PacketEvent | None:
        """Parse S2C 0x1772 (6002, 15B): body[0:4]=type(2000), body[4:8]=satiety."""
        if len(body) < 8:
            return None
        satiety = int.from_bytes(body[4:8], "little")
        if 0 <= satiety <= 1_000_000:
            self._last_satiety = satiety
            return SatietyEvent(
                timestamp=frame.timestamp,
                opcode=WORLD_OP_SATIETY_UPDATE,
                direction=frame.direction,
                satiety=satiety,
            )
        return None

    def _switch_map_if_needed(self, map_id: int) -> bool:
        if map_id != self._current_map_id:
            self._current_map_id = map_id
            self._self_pos = None
            self._last_hunted_kind = 0
            self._awaiting_engaged_field_kind = False
            self._field_players.clear()
            self._field_monsters.clear()
            self._field_monster_pos.clear()
            self._field_monster_spawn_ts.clear()
            self._field_player_pos.clear()
            self._field_in_battle_eids.clear()
            self._field_player_names.clear()
            self._bazaar_stalls.clear()
            self._last_map_signature = None
            return True
        return False

    @staticmethod
    def _read_uleb128(buf: bytes, off: int) -> tuple[int, int] | None:
        val = 0
        shift = 0
        while off < len(buf) and shift <= 28:
            b = buf[off]
            off += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, off
            shift += 7
        return None

    def _build_field_radar_event(self, frame: ReassembledFrame, opcode: int) -> FieldRadarEvent:
        monsters = tuple(
            FieldEntity(
                eid=eid,
                kind=self._field_monsters.get(eid, 0),
                name=self.resolve_monster_name(self._field_monsters.get(eid, 0))
                if self._field_monsters.get(eid, 0)
                else "몬스터",
                x=xy[0],
                y=xy[1],
                in_battle=(eid in self._field_in_battle_eids),
                spawned_at=self._field_monster_spawn_ts.get(eid, 0.0),
                is_player=False,
            )
            for eid, xy in self._field_monster_pos.items()
        )
        players = tuple(
            FieldEntity(
                eid=eid,
                kind=self._field_players.get(eid, 0),
                name=self._field_player_names.get(eid, ""),
                x=xy[0],
                y=xy[1],
                in_battle=(eid in self._field_in_battle_eids),
                spawned_at=0.0,
                is_player=True,
            )
            for eid, xy in self._field_player_pos.items()
            if eid != self._self_entity_id
        )
        sx = self._self_pos[0] if self._self_pos is not None else None
        sy = self._self_pos[1] if self._self_pos is not None else None
        return FieldRadarEvent(
            timestamp=frame.timestamp,
            opcode=opcode,
            direction=frame.direction,
            map_id=self._current_map_id,
            self_eid=self._self_entity_id,
            self_x=sx,
            self_y=sy,
            in_battle=self._in_battle,
            last_hunted_kind=self._last_hunted_kind,
            last_hunted_name=(
                self.resolve_monster_name(self._last_hunted_kind)
                if self._last_hunted_kind > 0
                else ""
            ),
            monsters=monsters,
            players=players,
        )

    def _handle_field_battle_state(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x044C (1100, 4B): [u16 eid][u16 state] -> entity entered/exited battle on field."""
        if len(body) < 4:
            return []
        eid = int.from_bytes(body[0:2], "little")
        state = int.from_bytes(body[2:4], "little")
        if eid == 0:
            return []
        if state != 0:
            self._field_in_battle_eids.add(eid)
            # Capture the exact field monster species we just clicked right after 0x044E
            if (
                self._awaiting_engaged_field_kind
                and eid >= 0x8000
                and 0.0 <= (frame.timestamp - self._battle_start_ts) <= 0.12
            ):
                near_self = True
                if self._self_pos is not None and eid in self._field_monster_pos:
                    mx, my = self._field_monster_pos[eid]
                    sx, sy = self._self_pos
                    near_self = (abs(mx - sx) + abs(my - sy)) <= 12
                if near_self:
                    fkind = self._field_monsters.get(eid, 0)
                    if fkind > 0:
                        self._last_hunted_kind = fkind
                        self._awaiting_engaged_field_kind = False
        else:
            self._field_in_battle_eids.discard(eid)
        if eid >= 0x8000 or eid in self._field_monster_pos or eid == self._self_entity_id:
            return [self._build_field_radar_event(frame, WORLD_OP_BATTLE_STATE)]
        return []

    def _handle_field_move(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x03EE (1006): [u8 count][uleb128 eid, uleb128 x, uleb128 y, u8 flag]*count."""
        if len(body) < 5:
            return []
        cnt = body[0]
        if cnt == 0 or cnt > 64:
            return []
        off = 1
        updated = False
        for _ in range(cnt):
            r_eid = self._read_uleb128(body, off)
            if r_eid is None:
                break
            eid, off = r_eid
            r_x = self._read_uleb128(body, off)
            if r_x is None:
                break
            x, off = r_x
            r_y = self._read_uleb128(body, off)
            if r_y is None:
                break
            y, off = r_y
            if off >= len(body):
                break
            off += 1  # trailing flag byte
            if not (0 <= x <= 2000 and 0 <= y <= 2000):
                continue
            if eid == self._self_entity_id and self._self_entity_id != 0:
                self._self_pos = (x, y)
                self._field_player_pos[eid] = (x, y)
                updated = True
            elif eid >= 0x8000:
                self._field_monster_pos[eid] = (x, y)
                if eid not in self._field_monster_spawn_ts:
                    self._field_monster_spawn_ts[eid] = 0.0
                if eid not in self._field_monsters:
                    self._field_monsters[eid] = 0
                updated = True
            else:
                self._field_player_pos[eid] = (x, y)
                updated = True

        if not updated:
            return []
        return [self._build_field_radar_event(frame, WORLD_OP_MOVE)]

    def _parse_bazaar_stall_from_player_record(self, rec: bytes) -> BazaarStall | None:
        """Decode private buy/sell stall data embedded at tail of a player record (0x0407 / 0x03F9).

        Verified layout (33/33 records on map #2 저잣거리):
            - rec[0:2]  u16 LE: entity_id (<0x8000)
            - rec[4:6]  u16 LE: pos_x
            - rec[6:8]  u16 LE: pos_y
            - rec[127] & 0x10 : 1 when player has an open bazaar stall
            - rec[127] & 0x02 : +1 extra byte before stall header
            - header: [u8 shop_type (1=buy, 2=sell)][u8 item_count (1..5)]
            - entries (8B each): [u8 kind_flag (0=item, 1=merc)][u8 slot][u16 id][u32 extra/level]
        """
        if len(rec) < 133:
            return None
        if not (rec[127] & 0x10):
            return None
        off = 131 + (1 if (rec[127] & 0x02) else 0)
        if off + 2 > len(rec):
            return None
        shop_type_raw = rec[off]
        cnt = rec[off + 1]
        if shop_type_raw not in (1, 2) or not (1 <= cnt <= 5):
            return None
        if off + 2 + cnt * 8 > len(rec):
            return None

        eid = int.from_bytes(rec[0:2], "little")
        pos_x = int.from_bytes(rec[4:6], "little")
        pos_y = int.from_bytes(rec[6:8], "little")
        shop_type = "buy" if shop_type_raw == 1 else "sell"

        items: list[BazaarStallItem] = []
        cur = off + 2
        for _ in range(cnt):
            ent = rec[cur : cur + 8]
            cur += 8
            kind_flag = ent[0]
            slot = ent[1]
            val_id = int.from_bytes(ent[2:4], "little")
            extra = int.from_bytes(ent[4:8], "little")
            if kind_flag == 1:
                lv = extra if 1 <= extra <= 400 else 0
                merc_label = self._monster_names.get(val_id, f"용병#{val_id}")
                items.append(
                    BazaarStallItem(
                        kind="merc",
                        slot=slot,
                        item_id=val_id,
                        item_name=f"{merc_label} (Lv.{lv})" if lv > 0 else merc_label,
                        level=lv,
                    )
                )
            else:
                items.append(
                    BazaarStallItem(
                        kind="item",
                        slot=slot,
                        item_id=val_id,
                        item_name=self.resolve_item_name(val_id),
                        level=0,
                    )
                )

        seller_name = self._field_player_names.get(eid) or f"상점#{eid:04X}"
        return BazaarStall(
            entity_id=eid,
            seller_name=seller_name,
            pos_x=pos_x,
            pos_y=pos_y,
            shop_type=shop_type,  # type: ignore[arg-type]
            items=tuple(items),
        )

    def _build_bazaar_event(self, frame: ReassembledFrame, opcode: int) -> BazaarEvent:
        ordered = tuple(
            sorted(
                self._bazaar_stalls.values(),
                key=lambda s: (0 if s.shop_type == "sell" else 1, s.pos_y, s.pos_x, s.entity_id),
            )
        )
        return BazaarEvent(
            timestamp=frame.timestamp,
            opcode=opcode,
            direction=frame.direction,
            map_id=self._current_map_id,
            stalls=ordered,
        )

    def _handle_map_enter_snapshot(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x0407 (1031): full zone/bazaar snapshot of nearby players & private stalls."""
        if len(body) < 30:
            return []
        map_id = int.from_bytes(body[22:24], "little")
        self._switch_map_if_needed(map_id)
        map_bytes = map_id.to_bytes(2, "little")

        # Locate all player record anchors [eid:2][map_id:2][x:2][y:2][kind_hi in 0x42/0x43]
        anchors: list[int] = []
        pos = 20
        limit = len(body) - 10
        while pos <= limit:
            if body[pos + 2 : pos + 4] == map_bytes and body[pos + 8] in (0x42, 0x43):
                eid = int.from_bytes(body[pos : pos + 2], "little")
                x = int.from_bytes(body[pos + 4 : pos + 6], "little")
                y = int.from_bytes(body[pos + 6 : pos + 8], "little")
                if 0 < eid < 0x8000 and 0 <= x <= 2000 and 0 <= y <= 2000:
                    anchors.append(pos)
                    pos += 100
                    continue
            pos += 1

        for idx, start in enumerate(anchors):
            end = anchors[idx + 1] if idx + 1 < len(anchors) else len(body)
            rec = body[start:end]
            eid = int.from_bytes(rec[0:2], "little")
            px = int.from_bytes(rec[4:6], "little")
            py = int.from_bytes(rec[6:8], "little")
            kind = int.from_bytes(rec[8:10], "little")
            self._field_players[eid] = kind
            if 0 <= px <= 2000 and 0 <= py <= 2000:
                self._field_player_pos[eid] = (px, py)
                if eid == self._self_entity_id and self._self_entity_id != 0:
                    self._self_pos = (px, py)
            stall = self._parse_bazaar_stall_from_player_record(rec)
            if stall is not None:
                self._bazaar_stalls[eid] = stall
            else:
                self._bazaar_stalls.pop(eid, None)

        events: list[PacketEvent] = []
        map_ev = self._build_field_map_event_if_changed(frame, WORLD_OP_MAP_ENTER_SNAPSHOT)
        if map_ev is not None:
            events.append(map_ev)
        events.append(self._build_bazaar_event(frame, WORLD_OP_MAP_ENTER_SNAPSHOT))
        return events

    def _build_field_map_event_if_changed(
        self,
        frame: ReassembledFrame,
        opcode: int,
    ) -> FieldMapEvent | None:
        counts = Counter(self._field_monsters.values())
        top_kinds = tuple(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
        sig = (self._current_map_id, len(self._field_players), len(self._field_monsters), top_kinds)
        if sig == self._last_map_signature:
            return None
        self._last_map_signature = sig
        monster_rows = tuple(
            (kind_id, self.resolve_monster_name(kind_id), cnt) for kind_id, cnt in top_kinds
        )
        named_players = tuple(
            self._field_player_names[eid]
            for eid in self._field_players
            if eid in self._field_player_names
        )[:20]
        return FieldMapEvent(
            timestamp=frame.timestamp,
            opcode=opcode,
            direction=frame.direction,
            map_id=self._current_map_id,
            player_count=len(self._field_players),
            total_monsters=len(self._field_monsters),
            monster_counts=monster_rows,
            nearby_players=named_players,
        )

    def _handle_field_spawn(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x03F9 (1017): field entity spawn (player <0x8000, monster >=0x8000)."""
        if len(body) < 10:
            return []
        eid = int.from_bytes(body[0:2], "little")
        map_id = int.from_bytes(body[2:4], "little")
        px = int.from_bytes(body[4:6], "little")
        py = int.from_bytes(body[6:8], "little")
        kind = int.from_bytes(body[8:10], "little")
        if eid == 0:
            return []
        switched = self._switch_map_if_needed(map_id)
        events: list[PacketEvent] = []
        stall_changed = switched
        valid_pos = 0 <= px <= 2000 and 0 <= py <= 2000
        self._field_in_battle_eids.discard(eid)
        if eid >= 0x8000:
            self._field_monsters[eid] = kind
            if valid_pos:
                self._field_monster_pos[eid] = (px, py)
            self._field_monster_spawn_ts[eid] = frame.timestamp
        else:
            self._field_players[eid] = kind
            if valid_pos:
                self._field_player_pos[eid] = (px, py)
                if eid == self._self_entity_id and self._self_entity_id != 0:
                    self._self_pos = (px, py)
            stall = self._parse_bazaar_stall_from_player_record(body)
            if stall is not None:
                self._bazaar_stalls[eid] = stall
                stall_changed = True
            elif eid in self._bazaar_stalls:
                del self._bazaar_stalls[eid]
                stall_changed = True

        map_ev = self._build_field_map_event_if_changed(frame, WORLD_OP_FIELD_SPAWN)
        if map_ev is not None:
            events.append(map_ev)
        if eid >= 0x8000 or eid == self._self_entity_id or switched:
            events.append(self._build_field_radar_event(frame, WORLD_OP_FIELD_SPAWN))
        if stall_changed:
            events.append(self._build_bazaar_event(frame, WORLD_OP_FIELD_SPAWN))
        return events

    def _handle_field_despawn(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x03FA (1018): field entity despawn / left viewport."""
        if len(body) < 2:
            return []
        eid = int.from_bytes(body[0:2], "little")
        removed = False
        monster_removed = False
        stall_removed = False
        self._field_in_battle_eids.discard(eid)
        if eid in self._field_monsters:
            del self._field_monsters[eid]
            removed = True
            monster_removed = True
        if eid in self._field_monster_pos:
            del self._field_monster_pos[eid]
            monster_removed = True
        self._field_monster_spawn_ts.pop(eid, None)
        if eid in self._field_players:
            del self._field_players[eid]
            self._field_player_names.pop(eid, None)
            removed = True
        self._field_player_pos.pop(eid, None)
        if eid in self._bazaar_stalls:
            del self._bazaar_stalls[eid]
            stall_removed = True
        if not removed and not monster_removed and not stall_removed:
            return []
        events: list[PacketEvent] = []
        map_ev = self._build_field_map_event_if_changed(frame, WORLD_OP_FIELD_DESPAWN)
        if map_ev is not None:
            events.append(map_ev)
        if monster_removed:
            events.append(self._build_field_radar_event(frame, WORLD_OP_FIELD_DESPAWN))
        if stall_removed:
            events.append(self._build_bazaar_event(frame, WORLD_OP_FIELD_DESPAWN))
        return events

    def _handle_field_bulk(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x03F8 (1016): bulk field entity spawns & despawns on movement/zone enter."""
        if len(body) < 8:
            return []
        add_cnt = int.from_bytes(body[0:2], "little")
        rem_cnt = int.from_bytes(body[2:4], "little")
        off = 8
        changed = False
        radar_changed = False

        # 1) Removed entity IDs (2 bytes each)
        if rem_cnt > 0 and off + rem_cnt * 2 <= len(body):
            for i in range(rem_cnt):
                eid = int.from_bytes(body[off + i * 2 : off + i * 2 + 2], "little")
                self._field_in_battle_eids.discard(eid)
                if eid in self._field_monsters:
                    del self._field_monsters[eid]
                    changed = True
                    radar_changed = True
                if eid in self._field_monster_pos:
                    del self._field_monster_pos[eid]
                    radar_changed = True
                self._field_monster_spawn_ts.pop(eid, None)
                if eid in self._field_players:
                    del self._field_players[eid]
                    self._field_player_names.pop(eid, None)
                    changed = True
                self._field_player_pos.pop(eid, None)
            off += rem_cnt * 2

        # 2) Added entities (monsters are fixed 22B; players are variable-length)
        if add_cnt > 0 and off + 10 <= len(body):
            first_map = int.from_bytes(body[off + 2 : off + 4], "little")
            if self._switch_map_if_needed(first_map):
                radar_changed = True
            parsed = 0
            map_needle = first_map.to_bytes(2, "little")
            while parsed < add_cnt and off + 10 <= len(body):
                eid = int.from_bytes(body[off : off + 2], "little")
                m_id = int.from_bytes(body[off + 2 : off + 4], "little")
                px = int.from_bytes(body[off + 4 : off + 6], "little")
                py = int.from_bytes(body[off + 6 : off + 8], "little")
                kind = int.from_bytes(body[off + 8 : off + 10], "little")
                if m_id != first_map or eid == 0:
                    break
                valid_pos = 0 <= px <= 2000 and 0 <= py <= 2000
                self._field_in_battle_eids.discard(eid)
                if eid >= 0x8000:
                    self._field_monsters[eid] = kind
                    if valid_pos:
                        self._field_monster_pos[eid] = (px, py)
                    self._field_monster_spawn_ts[eid] = frame.timestamp
                    changed = True
                    radar_changed = True
                    parsed += 1
                    off += 22
                else:
                    self._field_players[eid] = kind
                    if valid_pos:
                        self._field_player_pos[eid] = (px, py)
                        if eid == self._self_entity_id and self._self_entity_id != 0:
                            self._self_pos = (px, py)
                            radar_changed = True
                    changed = True
                    parsed += 1
                    # Advance to next record header anchored by matching map_id at [pos+2:pos+4]
                    next_off = len(body)
                    search_pos = off + 64
                    while search_pos + 10 <= len(body):
                        idx = body.find(map_needle, search_pos)
                        if idx == -1 or idx < 2 or idx + 8 > len(body):
                            break
                        cand_x = int.from_bytes(body[idx + 2 : idx + 4], "little")
                        cand_y = int.from_bytes(body[idx + 4 : idx + 6], "little")
                        cand_kind_hi = body[idx + 6]
                        if 0 <= cand_x <= 2000 and 0 <= cand_y <= 2000 and cand_kind_hi in (
                            0x42,
                            0x43,
                            0x4A,
                            0x4D,
                        ):
                            next_off = idx - 2
                            break
                        search_pos = idx + 1
                    off = next_off

        events: list[PacketEvent] = []
        if changed:
            map_ev = self._build_field_map_event_if_changed(frame, WORLD_OP_FIELD_BULK)
            if map_ev is not None:
                events.append(map_ev)
        if radar_changed:
            events.append(self._build_field_radar_event(frame, WORLD_OP_FIELD_BULK))
        return events

    def _handle_player_info(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x03FD (1021, 75B): player entity_id + CP949 nickname."""
        if len(body) < 28:
            return []
        eid = int.from_bytes(body[4:6], "little")
        nick = body[8:28].split(b"\x00", 1)[0].decode("cp949", errors="replace").strip()
        if eid <= 0 or not nick:
            return []
        self._field_player_names[eid] = nick
        if (
            self._self_entity_id == 0
            and self._player_name
            and self._player_name != "본캐"
            and nick == self._player_name
        ):
            self._self_entity_id = eid
            if eid in self._field_player_pos:
                self._self_pos = self._field_player_pos[eid]
        events: list[PacketEvent] = []
        if eid in self._bazaar_stalls:
            old = self._bazaar_stalls[eid]
            if old.seller_name != nick:
                self._bazaar_stalls[eid] = BazaarStall(
                    entity_id=old.entity_id,
                    seller_name=nick,
                    pos_x=old.pos_x,
                    pos_y=old.pos_y,
                    shop_type=old.shop_type,
                    items=old.items,
                )
                events.append(self._build_bazaar_event(frame, WORLD_OP_PLAYER_INFO))
        if eid in self._field_players:
            map_ev = self._build_field_map_event_if_changed(frame, WORLD_OP_PLAYER_INFO)
            if map_ev is not None:
                events.append(map_ev)
        return events

    def _handle_chat_register(self, frame: ReassembledFrame, body: bytes) -> None:
        if len(body) < 8:
            return None
        reader = BinaryReader(body, endian="<")
        reader.skip(6)
        name = reader.read_lp_string(len_size=2, encoding="cp949").rstrip("\x00").strip()
        if name:
            self._player_name = name
            self._unit_names.setdefault(0, name)
            self._last_login_info = (name, frame.timestamp)
        return None

    def _decode_chat_body(
        self,
        frame: ReassembledFrame,
        body: bytes,
        opcode: int,
        channel: str,
    ) -> list[PacketEvent]:
        reader = BinaryReader(body, endian="<")
        sender_id = reader.read_u32()
        sender_name = reader.read_lp_string(len_size=2, encoding="cp949").rstrip("\x00").strip()
        raw_msg = reader.read_lp_string(len_size=2, encoding="cp949").rstrip("\x00").strip()

        msg = (
            raw_msg[1:].strip()
            if channel == "shout" and len(raw_msg) > 1 and raw_msg[0].isdigit()
            else raw_msg
        )

        events: list[PacketEvent] = [
            ChatEvent(
                timestamp=frame.timestamp,
                opcode=opcode,
                direction=frame.direction,
                channel="shout" if channel == "shout" else "normal",
                sender_id=sender_id,
                sender_name=sender_name,
                message=msg,
            )
        ]

        if channel == "shout":
            m = _SHOUT_PRICE_RE.search(msg)
            if m:
                num = float(m.group("num"))
                unit = m.group("unit") or ""
                mult = (
                    100_000_000
                    if unit == "억"
                    else 10_000
                    if unit == "만"
                    else 1_000
                    if unit == "천"
                    else 1
                )
                price = int(round(num * mult))
                act_txt = m.group("act")
                action = "buy_order" if act_txt in ("삽", "사", "매입") else "listing"
                if price > 0:
                    events.append(
                        MarketEvent(
                            timestamp=frame.timestamp,
                            opcode=opcode,
                            direction=frame.direction,
                            item_id=0,
                            item_name=m.group("item"),
                            unit_price=price,
                            quantity=1,
                            seller_name=sender_name,
                            market_action=action,  # type: ignore[arg-type]
                            server_name="사통팔달",
                        )
                    )
        return events

    def _handle_chat_message(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        return self._decode_chat_body(frame, body, CHAT_OP_NORMAL, "normal")

    def _handle_shout_message(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        return self._decode_chat_body(frame, body, CHAT_OP_SHOUT, "shout")

    def _handle_battle_start_player(self, frame: ReassembledFrame, body: bytes) -> None:
        # body[0..1] = player entity ID, body[2..25] = 12 x u16 unit_kind_ids
        if len(body) >= 2:
            self._self_entity_id = int.from_bytes(body[0:2], "little")
            if self._self_entity_id in self._field_player_pos:
                self._self_pos = self._field_player_pos[self._self_entity_id]
        if len(body) >= 26:
            self._unit_kinds = [
                int.from_bytes(body[2 + i * 2 : 4 + i * 2], "little") for i in range(12)
            ]
        return None

    def _handle_battle_start_enemy(self, frame: ReassembledFrame, body: bytes) -> PacketEvent | None:
        if len(body) >= 6:
            self._current_enemy_id = int.from_bytes(body[4:6], "little")
            self._awaiting_engaged_field_kind = True
            self._battle_start_ts = frame.timestamp
            if self._last_hunted_kind == 0 and self._current_enemy_id > 0:
                self._last_hunted_kind = self._current_enemy_id
            was_in_battle = self._in_battle
            self._in_battle = True
            self._battle_kills = 0
            if not was_in_battle:
                return BattleStateEvent(
                    timestamp=frame.timestamp,
                    opcode=WORLD_OP_BATTLE_START_ENEMY,
                    direction=frame.direction,
                    in_battle=True,
                    reason=self.resolve_monster_name(self._current_enemy_id),
                )
        return None

    def _extract_03f0_unit_names(self, full_frame: bytes, active_count: int) -> list[str]:
        """Locate the 1..12 length-prefixed CP949 unit names inside S2C 0x03F0."""
        if active_count <= 0 or len(full_frame) < 0x350:
            return []

        search_end = min(len(full_frame) - 8, 0x0900)
        # Names immediately follow a run of >= 12 zero bytes in 0x0300..0x0900
        for pos in range(0x0300, search_end):
            if full_frame[pos] == 0:
                continue
            if not all(b == 0 for b in full_frame[pos - 12 : pos]):
                continue
            # Try parsing `active_count` consecutive [u8 len][CP949 name] entries
            cur = pos
            parsed: list[str] = []
            ok = True
            for _ in range(active_count):
                if cur >= len(full_frame):
                    ok = False
                    break
                nlen = full_frame[cur]
                cur += 1
                if not (2 <= nlen <= 20) or cur + nlen > len(full_frame):
                    ok = False
                    break
                raw_name = full_frame[cur : cur + nlen]
                cur += nlen
                try:
                    decoded = raw_name.decode("cp949")
                except UnicodeDecodeError:
                    ok = False
                    break
                if not _VALID_NAME_RE.match(decoded):
                    ok = False
                    break
                parsed.append(decoded.strip())
            if ok and len(parsed) == active_count:
                return parsed
        return []

    def _extract_03f0_initial_exp(
        self,
        full_frame: bytes,
        active_slots: list[int],
        max_offset: int,
    ) -> dict[int, tuple[int, int]]:
        """Extract pre-battle (level, current_exp) for all active slots from S2C 0x03F0."""
        if not active_slots or len(full_frame) <= 0x69:
            return {}

        # Read shared leading varint `v0` at 0x69 (same value heads every active unit block)
        v0, _ = read_zigzag_varint(full_frame, 0x69)
        v0_bytes = encode_zigzag_varint(v0)
        if not v0_bytes or v0 <= 0:
            return {}

        found: list[tuple[int, int]] = []
        cursor = 0x69
        end = min(len(full_frame) - 8, max_offset)

        while cursor < end and len(found) < len(active_slots):
            idx = full_frame.find(v0_bytes, cursor, end)
            if idx == -1:
                break
            off = idx + len(v0_bytes)
            exp_a, off = read_zigzag_varint(full_frame, off)
            exp_b, off = read_zigzag_varint(full_frame, off)
            lv_cur, off = read_zigzag_varint(full_frame, off)
            lv_max, off = read_zigzag_varint(full_frame, off)

            if (
                1 <= lv_cur <= 400
                and lv_cur <= lv_max <= 400
                and exp_a >= 0
                and exp_b >= 0
                and abs(exp_a - exp_b) <= max(500_000, int(max(exp_a, exp_b) * 0.05))
            ):
                found.append((lv_cur, exp_b))
                cursor = off
            else:
                cursor = idx + 1

        if len(found) != len(active_slots):
            return {}
        return {slot: found[i] for i, slot in enumerate(active_slots)}

    def _handle_battle_init_army(self, frame: ReassembledFrame, body: bytes) -> PacketEvent | None:
        """Parse S2C 0x03F0 battle start snapshot: 12 unit kinds, CP949 names, & pre-battle EXP."""
        full = frame.payload
        if len(full) < 100:
            # Short 0x03F0 control packet (e.g., 11B battle cancel/exit notice)
            if self._in_battle:
                self._in_battle = False
                return BattleStateEvent(
                    timestamp=frame.timestamp,
                    opcode=WORLD_OP_BATTLE_INIT_ARMY,
                    direction=frame.direction,
                    in_battle=False,
                    reason="0x03F0 short",
                )
            return None

        kinds = [int.from_bytes(full[0x45 + i * 2 : 0x47 + i * 2], "little") for i in range(12)]
        active_slots = [i for i, k in enumerate(kinds) if k != 0]
        if not active_slots:
            return None
        self._unit_kinds = kinds
        was_in_battle = self._in_battle
        self._in_battle = True

        names = self._extract_03f0_unit_names(full, len(active_slots))
        if names:
            for slot, nm in zip(active_slots, names):
                self._unit_names[slot] = nm
            if 0 in self._unit_names:
                self._player_name = self._unit_names[0]

        # Seed initial EXP baseline before Battle #1 finishes so even the 1st battle reports exact delta
        initial_stats = self._extract_03f0_initial_exp(full, active_slots, max_offset=0x03D0)
        for slot, (lv, exp_val) in initial_stats.items():
            self._unit_levels[slot] = lv
            if slot == 0:
                self._player_level = lv
            if slot not in self._unit_last_exp:
                self._unit_last_exp[slot] = exp_val

        if was_in_battle:
            return None
        return BattleStateEvent(
            timestamp=frame.timestamp,
            opcode=WORLD_OP_BATTLE_INIT_ARMY,
            direction=frame.direction,
            in_battle=True,
            reason=self.resolve_monster_name(self._current_enemy_id),
        )

    def _handle_battle_drop_reward(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x2777 (10103, 89 bytes) battle item drop packet.

        Observed layout:
            - body[50:54] u32 LE: dropped item_id (e.g., 6843, 7077, 7076, 9575)
            - body[54:58] u32 LE: dropped quantity (e.g., 1)
        Note: body[16:20] does NOT change player pocket gold in 0x0FA4 across battles,
        so it is NOT counted as gold_gained (preventing inflated cumulative revenue).
        """
        if len(body) < 58:
            return []

        events: list[PacketEvent] = []
        monster_name = self.resolve_monster_name(self._current_enemy_id)

        item_id = int.from_bytes(body[50:54], "little")
        qty = int.from_bytes(body[54:58], "little")
        if 0 < item_id < 100_000 and 0 < qty < 100_000:
            unit_val, source = self._price_book.resolve_price(item_id)
            events.append(
                DropEvent(
                    timestamp=frame.timestamp,
                    opcode=WORLD_OP_BATTLE_DROP_REWARD,
                    direction=frame.direction,
                    item_id=item_id,
                    item_name=self.resolve_item_name(item_id),
                    quantity=qty,
                    unit_value=unit_val,
                    monster_name=monster_name,
                    rarity="rare" if source == "육의전가" else "normal",
                )
            )
        return events

    def _handle_battle_end(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        was_in_battle = self._in_battle
        self._in_battle = False
        self._field_in_battle_eids.discard(self._self_entity_id)
        if not was_in_battle:
            return []
        events: list[PacketEvent] = [
            BattleStateEvent(
                timestamp=frame.timestamp,
                opcode=WORLD_OP_BATTLE_END,
                direction=frame.direction,
                in_battle=False,
                reason="0x308C",
            )
        ]
        if self._field_monster_pos or self._self_pos is not None:
            events.append(self._build_field_radar_event(frame, WORLD_OP_BATTLE_END))
        return events

    def _apply_0fa4_field_snapshot(self, frame: ReassembledFrame, fblock: bytes) -> bool:
        """Replace field entities with the fresh live snapshot embedded in S2C 0x0FA4.

        Verified layout of `fblock`:
            - fblock[0:4]   u32 LE: header/zone flag
            - fblock[4:8]   u32 LE: map_id
            - fblock[8:12]  u32 LE: self_x
            - fblock[12:16] u32 LE: self_y
            - fblock[16:]   entity records (22B fixed for monsters >=0x8000; variable for players)
        """
        if len(fblock) < 16:
            return False
        map_id = int.from_bytes(fblock[4:8], "little")
        sx = int.from_bytes(fblock[8:12], "little")
        sy = int.from_bytes(fblock[12:16], "little")
        if map_id <= 0 or map_id > 65535:
            return False

        # Preserve last_hunted_kind when returning to the SAME map; reset only on map change
        if map_id != self._current_map_id:
            self._switch_map_if_needed(map_id)
        else:
            self._field_players.clear()
            self._field_monsters.clear()
            self._field_monster_pos.clear()
            self._field_monster_spawn_ts.clear()
            self._field_player_pos.clear()
            self._field_in_battle_eids.clear()
            self._last_map_signature = None

        if 0 <= sx <= 2000 and 0 <= sy <= 2000:
            self._self_pos = (sx, sy)

        needle = map_id.to_bytes(2, "little")
        pos = 16
        while pos + 10 <= len(fblock):
            # If current offset matches map_id at [pos+2:pos+4], parse directly
            if fblock[pos + 2 : pos + 4] == needle:
                eid = int.from_bytes(fblock[pos : pos + 2], "little")
                px = int.from_bytes(fblock[pos + 4 : pos + 6], "little")
                py = int.from_bytes(fblock[pos + 6 : pos + 8], "little")
                kind = int.from_bytes(fblock[pos + 8 : pos + 10], "little")
                if eid != 0 and 0 <= px <= 2000 and 0 <= py <= 2000 and kind != 0:
                    if eid >= 0x8000:
                        self._field_monsters[eid] = kind
                        self._field_monster_pos[eid] = (px, py)
                        self._field_monster_spawn_ts[eid] = 0.0
                        pos += 22
                        continue
                    else:
                        self._field_players[eid] = kind
                        self._field_player_pos[eid] = (px, py)
                        if eid == self._self_entity_id and self._self_entity_id != 0:
                            self._self_pos = (px, py)
                        # Advance past player record to next valid map_id anchor
                        search = pos + 60
                        next_pos = len(fblock)
                        while search + 8 <= len(fblock):
                            idx = fblock.find(needle, search)
                            if idx == -1 or idx < 2 or idx + 8 > len(fblock):
                                break
                            cand_eid = int.from_bytes(fblock[idx - 2 : idx], "little")
                            cand_x = int.from_bytes(fblock[idx + 2 : idx + 4], "little")
                            cand_y = int.from_bytes(fblock[idx + 4 : idx + 6], "little")
                            cand_k = int.from_bytes(fblock[idx + 6 : idx + 8], "little")
                            if cand_eid != 0 and 0 <= cand_x <= 2000 and 0 <= cand_y <= 2000 and cand_k != 0:
                                next_pos = idx - 2
                                break
                            search = idx + 1
                        pos = next_pos
                        continue
            # Fallback resync to next map_id anchor
            idx = fblock.find(needle, pos + 2)
            if idx == -1 or idx < 2:
                break
            pos = idx - 2

        return True

    def _handle_battle_return(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x0FA4 post-battle return for ALL 1..12 units (main + mercenaries)."""
        self._in_battle = False
        self._field_in_battle_eids.discard(self._self_entity_id)
        events: list[PacketEvent] = [
            BattleStateEvent(
                timestamp=frame.timestamp,
                opcode=WORLD_OP_BATTLE_RETURN,
                direction=frame.direction,
                in_battle=False,
                reason="필드 복귀",
            )
        ]
        if len(body) < 12:
            if self._field_monster_pos or self._self_pos is not None:
                events.append(self._build_field_radar_event(frame, WORLD_OP_BATTLE_RETURN))
            return events

        off = 0
        _victory = body[off]
        off += 1
        unit_count = body[off]
        off += 1
        if not (1 <= unit_count <= 12):
            return events

        gold_val, off = read_zigzag_varint(body, off)
        prev_gold = self._player_gold
        if 0 <= gold_val <= 10**14:
            self._player_gold = gold_val
            if prev_gold is not None and 0 < (gold_val - prev_gold) < 100_000_000:
                events.append(
                    CombatEvent(
                        timestamp=frame.timestamp,
                        opcode=WORLD_OP_BATTLE_RETURN,
                        direction=frame.direction,
                        damage=0,
                        exp_gained=0,
                        gold_gained=gold_val - prev_gold,
                        source_name=self._player_name,
                        target_name=self.resolve_monster_name(self._current_enemy_id),
                        skill_name="전투금전(0x0FA4)",
                    )
                )
        satiety, off = read_zigzag_varint(body, off)
        if 0 <= satiety <= 1_000_000:
            self._last_satiety = satiety
            events.append(
                SatietyEvent(
                    timestamp=frame.timestamp,
                    opcode=WORLD_OP_BATTLE_RETURN,
                    direction=frame.direction,
                    satiety=satiety,
                )
            )
        off += 1  # flag
        if off + 4 > len(body):
            return events
        _ent_cnt = int.from_bytes(body[off : off + 2], "little")
        off += 2
        field_len = int.from_bytes(body[off : off + 2], "little")
        off += 2
        if off + field_len >= len(body):
            if self._field_monster_pos or self._self_pos is not None:
                events.append(self._build_field_radar_event(frame, WORLD_OP_BATTLE_RETURN))
            return events

        fblock = body[off : off + field_len]
        if self._apply_0fa4_field_snapshot(frame, fblock):
            map_ev = self._build_field_map_event_if_changed(frame, WORLD_OP_BATTLE_RETURN)
            if map_ev is not None:
                events.append(map_ev)
        if self._field_monster_pos or self._self_pos is not None:
            events.append(self._build_field_radar_event(frame, WORLD_OP_BATTLE_RETURN))

        after = body[off + field_len :]
        target = self.resolve_monster_name(self._current_enemy_id)
        cursor = 0

        for slot in range(unit_count):
            expected_kind = self._unit_kinds[slot] if slot < len(self._unit_kinds) else 0
            if expected_kind == 0:
                continue

            matched = False
            for pos in range(cursor, len(after) - 4):
                if after[pos] != slot:
                    continue
                lv, p1 = read_zigzag_varint(after, pos + 1)
                if not (1 <= lv <= 400):
                    continue
                exp_val, p2 = read_zigzag_varint(after, p1)
                if exp_val < 0 or exp_val > 10**15:
                    continue
                kind_val, p3 = read_zigzag_varint(after, p2)
                if kind_val != expected_kind:
                    continue

                prev_exp = self._unit_last_exp.get(slot)
                self._unit_last_exp[slot] = exp_val
                self._unit_levels[slot] = lv
                if slot == 0:
                    self._player_level = lv

                delta_exp = (exp_val - prev_exp) if prev_exp is not None else 0
                if delta_exp > 0:
                    events.append(
                        CombatEvent(
                            timestamp=frame.timestamp,
                            opcode=WORLD_OP_BATTLE_RETURN,
                            direction=frame.direction,
                            damage=0,
                            exp_gained=delta_exp,
                            gold_gained=0,
                            source_name=self._unit_display_label(slot, lv),
                            target_name=target,
                            skill_name=f"전투경험치(슬롯{slot})" if slot == 0 else f"용병경험치(슬롯{slot})",
                        )
                    )
                cursor = p3
                matched = True
                break

            if not matched:
                logger.debug("Slot %d (kind=%d) not matched in 0x0FA4", slot, expected_kind)

        return events

    def _handle_world_shout(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x1F82 (8066, 75 bytes) world trade shout / 사통팔달 banner.

        Observed layout:
            - body[0:20] : char[20] sender_name (CP949 null-terminated)
            - body[20]   : u8 icon/channel byte
            - body[21:]  : CP949 null-terminated message
        """
        if len(body) < 22:
            return []
        sender_name = body[:20].split(b"\x00", 1)[0].decode("cp949", errors="replace").strip()
        msg = body[21:].split(b"\x00", 1)[0].decode("cp949", errors="replace").strip()
        if not msg:
            return []

        events: list[PacketEvent] = [
            ChatEvent(
                timestamp=frame.timestamp,
                opcode=WORLD_OP_WORLD_SHOUT,
                direction=frame.direction,
                channel="shout",
                sender_id=0,
                sender_name=sender_name,
                message=msg,
            )
        ]

        m = _SHOUT_PRICE_RE.search(msg)
        if m:
            num = float(m.group("num"))
            unit = m.group("unit") or ""
            mult = (
                100_000_000
                if unit == "억"
                else 10_000
                if unit == "만"
                else 1_000
                if unit == "천"
                else 1
            )
            price = int(round(num * mult))
            act_txt = m.group("act")
            action = "buy_order" if act_txt in ("삽", "사", "매입") else "listing"
            if price > 0:
                events.append(
                    MarketEvent(
                        timestamp=frame.timestamp,
                        opcode=WORLD_OP_WORLD_SHOUT,
                        direction=frame.direction,
                        item_id=0,
                        item_name=m.group("item"),
                        unit_price=price,
                        quantity=1,
                        seller_name=sender_name,
                        market_action=action,  # type: ignore[arg-type]
                        server_name="사통팔달",
                    )
                )
        return events

    def _handle_game_clock(self, frame: ReassembledFrame, body: bytes) -> None:
        if len(body) >= 16:
            year = int.from_bytes(body[0:4], "little")
            month = int.from_bytes(body[4:8], "little")
            day = int.from_bytes(body[8:12], "little")
            hour = int.from_bytes(body[12:16], "little")
            self._last_clock = (year, month, day, hour)
        return None

    def _handle_shop_buy_resp(self, frame: ReassembledFrame, body: bytes) -> None:
        """Parse S2C 0x31CE (12750): village NPC shop purchase response -> sync current player gold."""
        if len(body) >= 20:
            res = int.from_bytes(body[0:2], "little")
            gold = int.from_bytes(body[12:20], "little")
            if res == 0 and 0 <= gold <= 10**14:
                self._player_gold = gold
        return None

    def _handle_shop_sell_resp(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x31D0 (12752): village NPC shop sale -> auto-learn exact 상재가 from gold delta."""
        if len(body) < 12:
            self._pending_shop_sell = None
            return []
        res = int.from_bytes(body[0:4], "little")
        new_gold = int.from_bytes(body[4:12], "little")
        pending = self._pending_shop_sell
        self._pending_shop_sell = None

        prev_gold = self._player_gold
        if res == 0 and 0 <= new_gold <= 10**14:
            self._player_gold = new_gold

        if res != 0 or pending is None or prev_gold is None:
            return []

        item_id, qty, req_ts = pending
        delta = new_gold - prev_gold
        if item_id <= 0 or qty <= 0 or delta <= 0 or (frame.timestamp - req_ts) > 10.0:
            return []

        unit_shop_price = int(round(delta / qty))
        if unit_shop_price <= 0:
            return []

        self._price_book.learn_shop_price(item_id, unit_shop_price)
        return [
            MarketEvent(
                timestamp=frame.timestamp,
                opcode=WORLD_OP_SHOP_SELL_RESP,
                direction=frame.direction,
                item_id=item_id,
                item_name=self.resolve_item_name(item_id),
                unit_price=unit_shop_price,
                quantity=qty,
                seller_name="상재 자동학습",
                market_action="sold",
                server_name="상재학습",
            )
        ]

    def _handle_market_listings(self, frame: ReassembledFrame, body: bytes) -> list[PacketEvent]:
        """Parse S2C 0x321F (12831) live Yuk-ui-jeon (육의전) auction listings."""
        if len(body) < 4:
            return []
        count = int.from_bytes(body[2:4], "little")
        record_size = 48
        if count == 0 or len(body) < 4 + record_size:
            return []

        events: list[PacketEvent] = []
        max_records = min(count, (len(body) - 4) // record_size)
        for idx in range(max_records):
            off = 4 + idx * record_size
            _listing_id, item_id, qty, _flags, unit_price = struct.unpack_from("<IIIIQ", body, off)
            seller_raw = body[off + 24 : off + 40]
            seller_name = seller_raw.split(b"\x00", 1)[0].decode("cp949", errors="replace").strip()
            if unit_price <= 0:
                continue
            # Cache observed market price for instant drop valuation
            prev = self._live_market_prices.get(item_id)
            if prev is None or unit_price < prev:
                self._live_market_prices[item_id] = unit_price

            events.append(
                MarketEvent(
                    timestamp=frame.timestamp,
                    opcode=WORLD_OP_MARKET_LISTINGS,
                    direction=frame.direction,
                    item_id=item_id,
                    item_name=self.resolve_item_name(item_id),
                    unit_price=unit_price,
                    quantity=max(1, qty),
                    seller_name=seller_name,
                    market_action="listing",
                    server_name="육의전",
                )
            )
        return events

    def _handle_c2s_world_frame(self, frame: ReassembledFrame, decoded: bytes) -> list[PacketEvent]:
        """Parse decoded port 8000 C2S shop-sell requests (`0x31CF`) & battle kills (`0x2043`)."""
        if len(decoded) >= 12 and int.from_bytes(decoded[0:4], "little") == C2S_SHOP_SELL_TAG:
            item_id = int.from_bytes(decoded[4:8], "little")
            qty = int.from_bytes(decoded[8:12], "little")
            if 0 < item_id < 100_000 and 0 < qty < 100_000:
                self._pending_shop_sell = (item_id, qty, frame.timestamp)
            return []

        if len(decoded) < 64:
            return []

        events: list[PacketEvent] = []
        offset = 28
        record_stride = 44
        min_record_bytes = 36

        while offset + min_record_bytes <= len(decoded):
            tag = int.from_bytes(decoded[offset : offset + 4], "little")
            if tag != C2S_BATTLE_KILL_TAG:
                break

            attacker_slot = int.from_bytes(decoded[offset + 8 : offset + 12], "little") ^ _MASK_PLAYER
            monster_kind = int.from_bytes(decoded[offset + 16 : offset + 20], "little") ^ _MASK_MONSTER
            enemy_slot = int.from_bytes(decoded[offset + 28 : offset + 32], "little") ^ _MASK_MONSTER

            if monster_kind > 0:
                self._current_enemy_id = monster_kind
            self._battle_kills += 1

            target_label = self.resolve_monster_name(monster_kind or self._current_enemy_id)
            events.append(
                CombatEvent(
                    timestamp=frame.timestamp,
                    opcode=C2S_BATTLE_KILL_TAG,
                    direction="C2S",
                    damage=0,
                    exp_gained=0,
                    gold_gained=0,
                    is_critical=False,
                    source_name=self._unit_display_label(attacker_slot),
                    target_name=f"{target_label} #{enemy_slot + 1}",
                    skill_name="몬스터 처치",
                )
            )
            offset += record_stride

        return events

    def parse(
        self,
        frame: ReassembledFrame,
        *,
        emit_unknown: bool = False,
    ) -> list[PacketEvent]:
        events = super().parse(frame, emit_unknown=emit_unknown)
        if emit_unknown:
            return [
                e
                for e in events
                if not (isinstance(e, UnknownPacketEvent) and e.opcode == 0x8000C250)
            ]
        return events


# Auto-register GersangParser in the global plugin registry
default_parser_registry.register("gersang", GersangParser)
