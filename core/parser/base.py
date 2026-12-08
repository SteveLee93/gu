"""Abstract packet parser interface, opcode registry, and safe binary helpers.

Designed around a registry pattern so game protocol updates (opcode remapping or
new packet formats) require only minimal, isolated handler changes.
"""

from __future__ import annotations

import logging
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Callable, Literal, TypeAlias

from core.events import PacketEvent, UnknownPacketEvent
from core.reassembler import Direction, FrameExtractor, PassthroughFramer, ReassembledFrame

logger = logging.getLogger(__name__)

Endian: TypeAlias = Literal["<", ">"]
OpcodeHandler: TypeAlias = Callable[
    [ReassembledFrame, bytes],
    PacketEvent | list[PacketEvent] | None,
]


class PacketParseError(ValueError):
    """Raised when a packet frame cannot be decoded (e.g., truncated or malformed)."""


class BinaryReader:
    """Bounds-checked sequential reader for binary packet payloads."""

    def __init__(self, data: bytes | memoryview, endian: Endian = "<") -> None:
        self._buf = memoryview(data)
        self._endian = endian
        self._offset = 0

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def remaining(self) -> int:
        return len(self._buf) - self._offset

    @property
    def eof(self) -> bool:
        return self._offset >= len(self._buf)

    def _require(self, size: int) -> None:
        if size < 0 or self._offset + size > len(self._buf):
            raise PacketParseError(
                f"패킷 페이로드 부족: offset={self._offset}, need={size}, "
                f"remaining={self.remaining}"
            )

    def read_bytes(self, size: int) -> bytes:
        self._require(size)
        chunk = bytes(self._buf[self._offset : self._offset + size])
        self._offset += size
        return chunk

    def skip(self, size: int) -> None:
        self._require(size)
        self._offset += size

    def _read_fmt(self, fmt: str) -> int | float:
        full_fmt = f"{self._endian}{fmt}"
        size = struct.calcsize(full_fmt)
        self._require(size)
        value = struct.unpack_from(full_fmt, self._buf, self._offset)[0]
        self._offset += size
        return value

    def read_u8(self) -> int:
        return int(self._read_fmt("B"))

    def read_i8(self) -> int:
        return int(self._read_fmt("b"))

    def read_bool(self) -> bool:
        return self.read_u8() != 0

    def read_u16(self) -> int:
        return int(self._read_fmt("H"))

    def read_i16(self) -> int:
        return int(self._read_fmt("h"))

    def read_u32(self) -> int:
        return int(self._read_fmt("I"))

    def read_i32(self) -> int:
        return int(self._read_fmt("i"))

    def read_u64(self) -> int:
        return int(self._read_fmt("Q"))

    def read_i64(self) -> int:
        return int(self._read_fmt("q"))

    def read_f32(self) -> float:
        return float(self._read_fmt("f"))

    def read_lp_string(
        self,
        *,
        len_size: int = 2,
        encoding: str = "utf-8",
        errors: str = "replace",
    ) -> str:
        """Read a length-prefixed string (1-, 2-, or 4-byte unsigned byte length)."""
        if len_size == 1:
            byte_len = self.read_u8()
        elif len_size == 2:
            byte_len = self.read_u16()
        elif len_size == 4:
            byte_len = self.read_u32()
        else:
            raise ValueError(f"Unsupported len_size: {len_size}")
        raw = self.read_bytes(byte_len)
        return raw.decode(encoding, errors=errors)

    def read_c_string(
        self,
        *,
        encoding: str = "utf-8",
        errors: str = "replace",
        fixed_size: int | None = None,
    ) -> str:
        """Read a null-terminated string (optionally inside a fixed-size field)."""
        if fixed_size is not None:
            raw = self.read_bytes(fixed_size)
            raw = raw.split(b"\x00", 1)[0]
            return raw.decode(encoding, errors=errors)

        rest = bytes(self._buf[self._offset :])
        nul_idx = rest.find(b"\x00")
        if nul_idx == -1:
            self._offset = len(self._buf)
            return rest.decode(encoding, errors=errors)
        self._offset += nul_idx + 1
        return rest[:nul_idx].decode(encoding, errors=errors)


class BinaryWriter:
    """Companion sequential writer for constructing binary test/mock packets."""

    def __init__(self, endian: Endian = "<") -> None:
        self._endian = endian
        self._buf = bytearray()

    def write_bytes(self, data: bytes) -> BinaryWriter:
        self._buf.extend(data)
        return self

    def _write_fmt(self, fmt: str, value: int | float) -> BinaryWriter:
        self._buf.extend(struct.pack(f"{self._endian}{fmt}", value))
        return self

    def write_u8(self, value: int) -> BinaryWriter:
        return self._write_fmt("B", value)

    def write_bool(self, value: bool) -> BinaryWriter:
        return self.write_u8(1 if value else 0)

    def write_u16(self, value: int) -> BinaryWriter:
        return self._write_fmt("H", value)

    def write_u32(self, value: int) -> BinaryWriter:
        return self._write_fmt("I", value)

    def write_u64(self, value: int) -> BinaryWriter:
        return self._write_fmt("Q", value)

    def write_lp_string(
        self,
        text: str,
        *,
        len_size: int = 2,
        encoding: str = "utf-8",
    ) -> BinaryWriter:
        encoded = text.encode(encoding)
        if len_size == 1:
            self.write_u8(len(encoded))
        elif len_size == 2:
            self.write_u16(len(encoded))
        elif len_size == 4:
            self.write_u32(len(encoded))
        else:
            raise ValueError(f"Unsupported len_size: {len_size}")
        self._buf.extend(encoded)
        return self

    def to_bytes(self) -> bytes:
        return bytes(self._buf)


class OpcodeRegistry:
    """Maps (opcode, optional direction) to isolated packet handler callables."""

    def __init__(self) -> None:
        self._directional: dict[tuple[int, Direction], OpcodeHandler] = {}
        self._wildcard: dict[int, OpcodeHandler] = {}

    def register(
        self,
        opcode: int,
        *,
        direction: Direction | None = None,
    ) -> Callable[[OpcodeHandler], OpcodeHandler]:
        """Decorator registering a handler for an opcode."""

        def decorator(func: OpcodeHandler) -> OpcodeHandler:
            self.register_handler(opcode, func, direction=direction)
            return func

        return decorator

    def register_handler(
        self,
        opcode: int,
        handler: OpcodeHandler,
        *,
        direction: Direction | None = None,
    ) -> None:
        if direction is None:
            self._wildcard[opcode] = handler
        else:
            self._directional[(opcode, direction)] = handler

    def unregister(
        self,
        opcode: int,
        *,
        direction: Direction | None = None,
    ) -> None:
        if direction is None:
            self._wildcard.pop(opcode, None)
        else:
            self._directional.pop((opcode, direction), None)

    def remap_opcode(
        self,
        old_opcode: int,
        new_opcode: int,
        *,
        direction: Direction | None = None,
    ) -> bool:
        """Move an existing handler to a new opcode (useful after game updates)."""
        if direction is None:
            handler = self._wildcard.pop(old_opcode, None)
            if handler is None:
                return False
            self._wildcard[new_opcode] = handler
            return True

        handler = self._directional.pop((old_opcode, direction), None)
        if handler is None:
            return False
        self._directional[(new_opcode, direction)] = handler
        return True

    def resolve(self, opcode: int, direction: Direction = "UNKNOWN") -> OpcodeHandler | None:
        """Resolve a handler, preferring direction-specific matches over wildcards."""
        handler = self._directional.get((opcode, direction))
        if handler is not None:
            return handler
        return self._wildcard.get(opcode)

    def registered_opcodes(self) -> set[int]:
        opcodes = set(self._wildcard.keys())
        opcodes.update(op for op, _ in self._directional.keys())
        return opcodes


@dataclass(slots=True)
class ParserStats:
    """Telemetry counters for packet parsing."""

    frames_received: int = 0
    events_emitted: int = 0
    unknown_opcodes: int = 0
    parse_errors: int = 0
    opcode_counts: dict[int, int] = field(default_factory=dict)


class BaseParser(ABC):
    """Abstract base class for pluggable protocol parsers."""

    def __init__(self) -> None:
        self.registry = OpcodeRegistry()
        self._stats = ParserStats()

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique identifier for this parser plugin."""

    @property
    def stats(self) -> ParserStats:
        return self._stats

    def preferred_framer(self) -> FrameExtractor:
        """Return the TCP FrameExtractor expected by this protocol."""
        return PassthroughFramer()

    @abstractmethod
    def extract_opcode_and_body(self, frame: ReassembledFrame) -> tuple[int, bytes]:
        """Parse protocol header and return `(opcode, body_bytes)`.

        Raise `PacketParseError` if the frame is too short or invalid.
        """

    def parse(
        self,
        frame: ReassembledFrame,
        *,
        emit_unknown: bool = False,
    ) -> list[PacketEvent]:
        """Dispatch a reassembled frame to its registered opcode handler."""
        self._stats.frames_received += 1

        try:
            opcode, body = self.extract_opcode_and_body(frame)
        except PacketParseError as exc:
            self._stats.parse_errors += 1
            logger.warning("Header parse error in %s: %s", self.name, exc)
            return []
        except Exception:
            self._stats.parse_errors += 1
            logger.exception("Unexpected header parse error in %s", self.name)
            return []

        self._stats.opcode_counts[opcode] = self._stats.opcode_counts.get(opcode, 0) + 1
        handler = self.registry.resolve(opcode, frame.direction)

        if handler is None:
            self._stats.unknown_opcodes += 1
            if emit_unknown:
                event = UnknownPacketEvent(
                    timestamp=frame.timestamp,
                    opcode=opcode,
                    direction=frame.direction,
                    raw_length=len(frame.payload),
                    payload_preview=body[:32],
                )
                self._stats.events_emitted += 1
                return [event]
            return []

        try:
            result = handler(frame, body)
        except PacketParseError as exc:
            self._stats.parse_errors += 1
            logger.warning(
                "Body parse error in %s for opcode=0x%04X: %s",
                self.name,
                opcode,
                exc,
            )
            return []
        except Exception:
            self._stats.parse_errors += 1
            logger.exception(
                "Unexpected handler error in %s for opcode=0x%04X",
                self.name,
                opcode,
            )
            return []

        if result is None:
            return []
        events = result if isinstance(result, list) else [result]
        self._stats.events_emitted += len(events)
        return events

    def reset_stats(self) -> None:
        self._stats = ParserStats()


class ParserRegistry:
    """Plugin registry allowing parsers to be swapped cleanly by name."""

    def __init__(self) -> None:
        self._factories: dict[str, Callable[..., BaseParser]] = {}

    def register(self, name: str, factory: Callable[..., BaseParser]) -> None:
        key = name.strip().lower()
        if not key:
            raise ValueError("Parser name must not be empty")
        self._factories[key] = factory

    def create(self, name: str, **kwargs: object) -> BaseParser:
        key = name.strip().lower()
        factory = self._factories.get(key)
        if factory is None:
            available = ", ".join(sorted(self._factories)) or "(none)"
            raise KeyError(
                f"등록되지 않은 파서입니다: {name!r} (사용 가능: {available})"
            )
        return factory(**kwargs)

    def available_parsers(self) -> list[str]:
        return sorted(self._factories.keys())


# Global default plugin registry
default_parser_registry = ParserRegistry()
