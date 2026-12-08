"""Extensible packet parser plugins and stream-to-event pipeline."""

from core.parser.base import (
    BaseParser,
    BinaryReader,
    BinaryWriter,
    OpcodeHandler,
    OpcodeRegistry,
    PacketParseError,
    ParserRegistry,
    ParserStats,
    default_parser_registry,
)
from core.parser.gersang_parser import GersangParser, is_gersang_movement_frame
from core.parser.mock_parser import MockOpcode, MockPacketBuilder, MockParser
from core.parser.pipeline import StreamParserWorker

__all__ = [
    "BaseParser",
    "BinaryReader",
    "BinaryWriter",
    "GersangParser",
    "MockOpcode",
    "MockPacketBuilder",
    "MockParser",
    "OpcodeHandler",
    "OpcodeRegistry",
    "PacketParseError",
    "ParserRegistry",
    "ParserStats",
    "StreamParserWorker",
    "default_parser_registry",
    "is_gersang_movement_frame",
]
