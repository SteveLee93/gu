"""Mock (dummy) packet parser and synthetic packet builder for pipeline verification.

Wire format (little-endian):
    [uint16 total_length][uint16 opcode][body...]

Can be swapped out for a real game-specific BaseParser plugin once actual
protocol opcodes and packet layouts are reverse-engineered.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Mapping, cast

from core.events import (
    CombatEvent,
    DropEvent,
    ItemRarity,
    MarketAction,
    MarketEvent,
    PacketEvent,
)
from core.parser.base import (
    BaseParser,
    BinaryReader,
    BinaryWriter,
    PacketParseError,
    default_parser_registry,
)
from core.reassembler import FrameExtractor, LengthPrefixedFramer, ReassembledFrame

_VALID_RARITIES = {"normal", "rare", "epic", "legendary"}
_VALID_MARKET_ACTIONS = {"listing", "sold", "buy_order"}


class MockOpcode(IntEnum):
    """Sample opcodes for verifying Combat, Drop, and Market pipelines."""

    COMBAT_HIT = 0x0101
    ITEM_DROP = 0x0201
    MARKET_PRICE = 0x0301


class MockPacketBuilder:
    """Helper that encodes structured events into wire-format mock packets."""

    @staticmethod
    def wrap_frame(opcode: int, body: bytes) -> bytes:
        """Prepend `[uint16 total_len][uint16 opcode]` header."""
        total_len = 4 + len(body)
        if total_len > 0xFFFF:
            raise ValueError(f"Mock packet too large: {total_len} bytes")
        header = (
            BinaryWriter("<")
            .write_u16(total_len)
            .write_u16(opcode)
            .to_bytes()
        )
        return header + body

    @classmethod
    def build_combat_packet(
        cls,
        *,
        damage: int,
        exp_gained: int = 0,
        gold_gained: int = 0,
        is_critical: bool = False,
        source_name: str = "본캐",
        target_name: str = "흉수",
        skill_name: str = "허영갑주",
        opcode: int = MockOpcode.COMBAT_HIT,
    ) -> bytes:
        body = (
            BinaryWriter("<")
            .write_u32(damage)
            .write_u32(exp_gained)
            .write_u32(gold_gained)
            .write_bool(is_critical)
            .write_lp_string(source_name)
            .write_lp_string(target_name)
            .write_lp_string(skill_name)
            .to_bytes()
        )
        return cls.wrap_frame(opcode, body)

    @classmethod
    def build_drop_packet(
        cls,
        *,
        item_id: int,
        item_name: str,
        quantity: int = 1,
        unit_value: int = 0,
        monster_name: str = "흉수",
        rarity: ItemRarity = "normal",
        opcode: int = MockOpcode.ITEM_DROP,
    ) -> bytes:
        body = (
            BinaryWriter("<")
            .write_u32(item_id)
            .write_u16(quantity)
            .write_u64(unit_value)
            .write_lp_string(item_name)
            .write_lp_string(monster_name)
            .write_lp_string(rarity)
            .to_bytes()
        )
        return cls.wrap_frame(opcode, body)

    @classmethod
    def build_market_packet(
        cls,
        *,
        item_id: int,
        item_name: str,
        unit_price: int,
        quantity: int = 1,
        seller_name: str = "상단상인",
        market_action: MarketAction = "listing",
        server_name: str = "백호",
        opcode: int = MockOpcode.MARKET_PRICE,
    ) -> bytes:
        body = (
            BinaryWriter("<")
            .write_u32(item_id)
            .write_u64(unit_price)
            .write_u32(quantity)
            .write_lp_string(item_name)
            .write_lp_string(seller_name)
            .write_lp_string(market_action)
            .write_lp_string(server_name)
            .to_bytes()
        )
        return cls.wrap_frame(opcode, body)

    @classmethod
    def build_unknown_packet(cls, opcode: int = 0x9999, body: bytes = b"\xDE\xAD\xBE\xEF") -> bytes:
        return cls.wrap_frame(opcode, body)

    @classmethod
    def build_sample_session_frames(cls) -> list[bytes]:
        """Generate a realistic batch of dummy hunting and market packets."""
        return [
            cls.build_combat_packet(
                damage=48500,
                exp_gained=120000,
                gold_gained=35000,
                is_critical=True,
                source_name="각성궁기",
                target_name="염라대왕",
                skill_name="천벌화시",
            ),
            cls.build_drop_packet(
                item_id=50012,
                item_name="봉인의돌",
                quantity=1,
                unit_value=18_500_000,
                monster_name="염라대왕",
                rarity="rare",
            ),
            cls.build_combat_packet(
                damage=31200,
                exp_gained=95000,
                gold_gained=22000,
                is_critical=False,
                source_name="각성궁기",
                target_name="염라대왕",
                skill_name="평타",
            ),
            cls.build_drop_packet(
                item_id=10045,
                item_name="정기의구슬조각(화)",
                quantity=3,
                unit_value=450_000,
                monster_name="염라대왕",
                rarity="normal",
            ),
            cls.build_market_packet(
                item_id=50012,
                item_name="봉인의돌",
                unit_price=18_800_000,
                quantity=5,
                seller_name="한양거상",
                market_action="listing",
                server_name="백호",
            ),
            cls.build_market_packet(
                item_id=50012,
                item_name="봉인의돌",
                unit_price=18_400_000,
                quantity=2,
                seller_name="개성상인",
                market_action="sold",
                server_name="백호",
            ),
        ]


class MockParser(BaseParser):
    """Reference parser plugin demonstrating the opcode registry architecture."""

    HEADER_SIZE = 4  # 2-byte total length + 2-byte opcode

    def __init__(
        self,
        opcode_overrides: Mapping[str, int] | None = None,
    ) -> None:
        super().__init__()
        overrides = dict(opcode_overrides or {})
        self._op_combat = int(overrides.get("combat_hit", MockOpcode.COMBAT_HIT))
        self._op_drop = int(overrides.get("item_drop", MockOpcode.ITEM_DROP))
        self._op_market = int(overrides.get("market_price", MockOpcode.MARKET_PRICE))
        self._register_handlers()

    @property
    def name(self) -> str:
        return "mock"

    def preferred_framer(self) -> FrameExtractor:
        return LengthPrefixedFramer(
            header_size=2,
            byteorder="little",
            includes_header=True,
            max_frame_size=65536,
        )

    def extract_opcode_and_body(self, frame: ReassembledFrame) -> tuple[int, bytes]:
        if len(frame.payload) < self.HEADER_SIZE:
            raise PacketParseError(
                f"Mock 프레임 헤더가 너무 짧습니다 ({len(frame.payload)} bytes < {self.HEADER_SIZE})"
            )
        reader = BinaryReader(frame.payload, endian="<")
        declared_len = reader.read_u16()
        opcode = reader.read_u16()
        if declared_len != len(frame.payload):
            raise PacketParseError(
                f"헤더 길이 불일치: declared={declared_len}, actual={len(frame.payload)}"
            )
        return opcode, frame.payload[self.HEADER_SIZE :]

    def _register_handlers(self) -> None:
        self.registry.register_handler(self._op_combat, self._parse_combat_hit)
        self.registry.register_handler(self._op_drop, self._parse_item_drop)
        self.registry.register_handler(self._op_market, self._parse_market_price)

    def _parse_combat_hit(self, frame: ReassembledFrame, body: bytes) -> PacketEvent:
        reader = BinaryReader(body, endian="<")
        damage = reader.read_u32()
        exp_gained = reader.read_u32()
        gold_gained = reader.read_u32()
        is_critical = reader.read_bool()
        source_name = reader.read_lp_string()
        target_name = reader.read_lp_string()
        skill_name = reader.read_lp_string()

        return CombatEvent(
            timestamp=frame.timestamp,
            opcode=self._op_combat,
            direction=frame.direction,
            damage=damage,
            exp_gained=exp_gained,
            gold_gained=gold_gained,
            is_critical=is_critical,
            source_name=source_name,
            target_name=target_name,
            skill_name=skill_name,
        )

    def _parse_item_drop(self, frame: ReassembledFrame, body: bytes) -> PacketEvent:
        reader = BinaryReader(body, endian="<")
        item_id = reader.read_u32()
        quantity = reader.read_u16()
        unit_value = reader.read_u64()
        item_name = reader.read_lp_string()
        monster_name = reader.read_lp_string()
        raw_rarity = reader.read_lp_string().lower()
        rarity: ItemRarity = (
            cast(ItemRarity, raw_rarity) if raw_rarity in _VALID_RARITIES else "normal"
        )

        return DropEvent(
            timestamp=frame.timestamp,
            opcode=self._op_drop,
            direction=frame.direction,
            item_id=item_id,
            item_name=item_name,
            quantity=quantity,
            unit_value=unit_value,
            monster_name=monster_name,
            rarity=rarity,
        )

    def _parse_market_price(self, frame: ReassembledFrame, body: bytes) -> PacketEvent:
        reader = BinaryReader(body, endian="<")
        item_id = reader.read_u32()
        unit_price = reader.read_u64()
        quantity = reader.read_u32()
        item_name = reader.read_lp_string()
        seller_name = reader.read_lp_string()
        raw_action = reader.read_lp_string().lower()
        action: MarketAction = (
            cast(MarketAction, raw_action)
            if raw_action in _VALID_MARKET_ACTIONS
            else "listing"
        )
        server_name = reader.read_lp_string()

        return MarketEvent(
            timestamp=frame.timestamp,
            opcode=self._op_market,
            direction=frame.direction,
            item_id=item_id,
            item_name=item_name,
            unit_price=unit_price,
            quantity=quantity,
            seller_name=seller_name,
            market_action=action,
            server_name=server_name,
        )


# Auto-register MockParser in the global plugin registry
default_parser_registry.register("mock", MockParser)
