"""Stream & Parser worker layer connecting Capture Queue -> Reassembler -> BaseParser.

Designed to run in a dedicated background thread so UI layers (PyQt6 in Step 3)
receive normalized PacketEvent objects without blocking the main GUI thread.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Callable

from core.capture import CapturedPacket
from core.events import PacketEvent
from core.parser.base import BaseParser
from core.reassembler import ReassembledFrame, TcpStreamReassembler

logger = logging.getLogger(__name__)


class StreamParserWorker:
    """Consumes CapturedPackets, reassembles TCP streams, and emits PacketEvents."""

    def __init__(
        self,
        input_queue: queue.Queue[CapturedPacket],
        reassembler: TcpStreamReassembler,
        parser: BaseParser,
        *,
        on_event: Callable[[PacketEvent], None] | None = None,
        on_frame: Callable[[ReassembledFrame], None] | None = None,
        event_queue: queue.Queue[PacketEvent] | None = None,
        emit_unknown: bool = False,
        cleanup_interval_sec: float = 30.0,
    ) -> None:
        self._input_queue = input_queue
        self._reassembler = reassembler
        self._parser = parser
        self._on_event = on_event
        self._on_frame = on_frame
        self._event_queue = event_queue
        self._emit_unknown = emit_unknown
        self._cleanup_interval_sec = cleanup_interval_sec

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def parser(self) -> BaseParser:
        return self._parser

    @property
    def reassembler(self) -> TcpStreamReassembler:
        return self._reassembler

    def process_packet(self, packet: CapturedPacket) -> list[PacketEvent]:
        """Synchronously push one packet through reassembly and parsing."""
        emitted: list[PacketEvent] = []
        frames = self._reassembler.feed(packet)
        for frame in frames:
            if self._on_frame is not None:
                try:
                    self._on_frame(frame)
                except Exception:
                    logger.exception("Unhandled error in on_frame callback")

            events = self._parser.parse(frame, emit_unknown=self._emit_unknown)
            for event in events:
                emitted.append(event)
                if self._event_queue is not None:
                    try:
                        self._event_queue.put_nowait(event)
                    except queue.Full:
                        logger.warning("Event queue full; dropping %s", event.event_type)
                if self._on_event is not None:
                    try:
                        self._on_event(event)
                    except Exception:
                        logger.exception("Unhandled error in on_event callback")
        return emitted

    def start(self) -> None:
        """Start the background worker thread."""
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="StreamParserWorkerThread",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Signal the worker thread to exit and wait for completion."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def _run_loop(self) -> None:
        last_cleanup = time.time()
        while not self._stop_event.is_set():
            try:
                packet = self._input_queue.get(timeout=0.1)
            except queue.Empty:
                now = time.time()
                if now - last_cleanup >= self._cleanup_interval_sec:
                    self._reassembler.cleanup_stale_streams(now)
                    last_cleanup = now
                continue

            try:
                self.process_packet(packet)
            finally:
                self._input_queue.task_done()
