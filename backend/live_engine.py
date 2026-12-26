"""
backend/live_engine.py

The live path: packets -> windows of 10 -> calibrated alert summaries -> the dashboard.

Two packet sources feed the same engine:
  live      packets that tcpdump writes into a FIFO from inside the lab (lab/live_feed.sh).
            Events carry source "live".
  playback  a recorded lab capture played back in real time (IDS_PCAP). Events carry source
            "pcap", so a recording is never presented as live (docs/DECISIONS.md #23).

Two threads do the work so that neither blocks the web server:
  reader   reads packets (a blocking read) and turns them into windows of 10 packets;
  worker   scores the windows in batches and sends a summary event at most every 0.25 s.
A summary event describes the LAST 50 windows, not one window (ensemble/calibrated_rule.py):
final_score is the share of those windows the rule flagged, risk_level is read from that
share, and model_breakdown holds the share each model flags on its own.
"""
from __future__ import annotations

import asyncio
import os
import queue
import struct
import threading
import time
from pathlib import Path
from typing import Callable, Iterable, Iterator

import dpkt
import numpy as np
import pandas as pd

from backend import model_runtime
from ensemble.calibrated_rule import BenignCalibration, RollingAlert
from live.feature_extractor import FEATURE_COLUMNS, WindowExtractor, read_pcap
from shared.schemas import RiskEvent

CALIBRATION_PATH = model_runtime.MODELS_DIR / "benign_calibration.npz"
DEFAULT_FIFO = "/tmp/ids-live.fifo"

EMIT_INTERVAL = 0.25     # seconds between summary events, so at most 4 per second
IDLE_AFTER = 1.5         # seconds without windows before the alert state is cleared
BATCH_MAX = 512          # windows scored per call into the models
QUEUE_MAX = 50_000       # windows waiting between the two threads

_EMPTY = object()


def _dominant_protocol(frame: pd.DataFrame) -> str:
    means = frame[["TCP", "UDP", "ICMP", "ARP"]].mean()
    return str(means.idxmax()) if means.max() >= 0.5 else "Mixed"


class LiveScorer:
    """Scores batches of windows and keeps the rolling alert state."""

    def __init__(self, calibration: BenignCalibration, source: str = "live",
                 oriented_fn: Callable | None = None, fill_fn: Callable | None = None):
        self.calibration = calibration
        self.source = source
        self.oriented_fn = oriented_fn or model_runtime.oriented_scores
        self.fill_fn = fill_fn or model_runtime.fill_neutralized
        self.alert = RollingAlert()
        self.windows_scored = 0
        self._protocol: str | None = None
        self._seq = 0

    def process(self, windows) -> None:
        frame = pd.DataFrame([w.features.to_dict() for w in windows], columns=FEATURE_COLUMNS)
        oriented = self.oriented_fn(self.fill_fn(frame))
        self.alert.add(self.calibration.flags(oriented))
        self.windows_scored += len(windows)
        self._protocol = _dominant_protocol(frame)

    def event(self, now: float | None = None) -> RiskEvent:
        share, level, per_model = self.alert.state()
        self._seq += 1
        return RiskEvent(
            flow_id=f"{self.source}-{self._seq}",
            timestamp=time.time() if now is None else now,
            risk_level=level,
            final_score=round(share, 4),
            model_breakdown={m: round(v, 4) for m, v in per_model.items()},
            protocol=self._protocol,
            attack_category=None,        # not known for live traffic
            source=self.source,
        )


def reader(packet_factory: Callable[[], Iterable], windows_q: queue.Queue,
           stop: threading.Event, stats: dict) -> None:
    """Packets in, windows out. Puts None on the queue when the packets end."""
    extractor = WindowExtractor()
    try:
        for ts, buf in packet_factory():
            if stop.is_set():
                break
            window = extractor.add(ts, buf)
            if window is not None:
                try:
                    windows_q.put_nowait(window)
                except queue.Full:
                    stats["dropped"] = stats.get("dropped", 0) + 1
    except Exception as exc:                      # report it; do not die silently
        stats["error"] = repr(exc)
        print(f"[live] packet reader stopped: {exc!r}")
    finally:
        while not stop.is_set():
            try:
                windows_q.put(None, timeout=0.5)
                break
            except queue.Full:
                continue


def pump(windows_q: queue.Queue, scorer: LiveScorer, emit: Callable[[RiskEvent], None],
         stop: threading.Event, emit_interval: float = EMIT_INTERVAL, idle_after: float = IDLE_AFTER,
         batch_max: int = BATCH_MAX, clock: Callable[[], float] = time.monotonic) -> None:
    """Worker loop: score windows in batches, emit a summary every emit_interval seconds while
    traffic flows, and clear the alert (one calm event) when it stops or the stream ends."""
    last_emit = last_window = clock()
    ended = False
    while not stop.is_set() and not ended:
        pending = []
        try:
            item = windows_q.get(timeout=0.05)
        except queue.Empty:
            item = _EMPTY
        if item is None:
            ended = True
        elif item is not _EMPTY:
            pending.append(item)
            while len(pending) < batch_max:
                try:
                    nxt = windows_q.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    ended = True
                    break
                pending.append(nxt)
        if pending:
            scorer.process(pending)
            last_window = clock()
        now = clock()
        if len(scorer.alert) and now - last_emit >= emit_interval:
            emit(scorer.event())
            last_emit = now
        if len(scorer.alert) and now - last_window >= idle_after:
            scorer.alert.reset()
            emit(scorer.event())
            last_emit = now
    if ended and len(scorer.alert):
        emit(scorer.event())
        scorer.alert.reset()
        emit(scorer.event())


# ------------------------------------------------------------------ packet sources
def fifo_packets(path: str) -> Iterator[tuple[float, bytes]]:
    """Packets from a FIFO that tcpdump writes. Reopens when the capture restarts."""
    while True:
        with open(path, "rb") as f:               # blocks until tcpdump starts writing
            try:
                for ts, buf in dpkt.pcap.Reader(f):
                    yield ts, buf
            except (dpkt.NeedData, struct.error, ValueError):
                pass


def paced(packets: Iterable, speed: float = 1.0) -> Iterator[tuple[float, bytes]]:
    """Release packets at their recorded pace (speed 2 = twice as fast)."""
    first_ts = None
    started = time.monotonic()
    for ts, buf in packets:
        if first_ts is None:
            first_ts = ts
        delay = started + (ts - first_ts) / speed - time.monotonic()
        if delay > 0.002:
            time.sleep(delay)
        yield ts, buf


# ------------------------------------------------------------------ the two entry points
async def _run(packet_factory: Callable[[], Iterable], source: str,
               ready_event: asyncio.Event | None = None) -> None:
    from backend.websocket_manager import manager   # imported here: needs the web framework

    loop = asyncio.get_running_loop()
    calibration = BenignCalibration.load(CALIBRATION_PATH)
    await loop.run_in_executor(None, model_runtime.load_runtime)
    scorer = LiveScorer(calibration, source=source)

    windows_q: queue.Queue = queue.Queue(maxsize=QUEUE_MAX)
    stop = threading.Event()
    stats: dict = {}

    def emit(event: RiskEvent) -> None:
        asyncio.run_coroutine_threadsafe(manager.broadcast(event), loop)

    threads = [
        threading.Thread(target=reader, args=(packet_factory, windows_q, stop, stats), daemon=True),
        threading.Thread(target=pump, args=(windows_q, scorer, emit, stop), daemon=True),
    ]
    for t in threads:
        t.start()
    print(f"[live] engine running, source={source}")
    if ready_event is not None:
        ready_event.set()
    try:
        while any(t.is_alive() for t in threads):
            await asyncio.sleep(0.5)
    finally:
        stop.set()
        if stats.get("dropped"):
            print(f"[live] {stats['dropped']} windows were dropped because scoring fell behind")


async def run_live(fifo_path: str | None = None,
                   ready_event: asyncio.Event | None = None) -> None:
    path = fifo_path or os.environ.get("IDS_FIFO", DEFAULT_FIFO)
    await _run(lambda: fifo_packets(path), "live", ready_event)


async def run_playback(pcap_path: str, speed: float = 1.0, loop_forever: bool = True) -> None:
    if not Path(pcap_path).exists():
        raise FileNotFoundError(f"IDS_PCAP file not found: {pcap_path}")

    def packets():
        while True:
            yield from paced(read_pcap(pcap_path), speed)
            if not loop_forever:
                return

    await _run(packets, "pcap")
