"""
tests/test_live_engine.py

Covers backend/live_engine.py: windows to summary events, the alert levels they show, the packet
reader, and the idle behaviour. A fake scoring function (small frames look anomalous) stands in
for the real models, so no TensorFlow is needed; the question tested is the plumbing.

    python -m pytest tests/test_live_engine.py
"""
import queue
import random
import threading
import time

import dpkt
import numpy as np
import pandas as pd
import pytest

from backend import live_engine
from ensemble.calibrated_rule import BenignCalibration
from live.feature_extractor import extract_windows, read_pcap

SRC, DST = b"\xc0\xa8\x4d\x14", b"\xc0\xa8\x4d\x0a"


def _eth(ip):
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x02" * 6,
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def tcp_frame(length):
    tcp = dpkt.tcp.TCP(sport=40000, dport=443, flags=dpkt.tcp.TH_ACK, data=b"x" * (length - 54))
    ip = dpkt.ip.IP(src=SRC, dst=DST, p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=tcp)
    ip.len = len(ip)
    return _eth(ip)


def icmp_frame():
    icmp = dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b""))
    ip = dpkt.ip.IP(src=SRC, dst=DST, p=dpkt.ip.IP_PROTO_ICMP, ttl=64, data=icmp)
    ip.len = len(ip)
    return _eth(ip)


def windows_from(frames):
    return list(extract_windows([(1000.0 + i * 0.001, f) for i, f in enumerate(frames)]))


def fake_oriented(frame):
    """Small frames look anomalous. Same shape of output as model_runtime.oriented_scores."""
    score = np.clip(1300.0 - frame["Tot size"].to_numpy(dtype=float), 0, None)
    return {"isolation_forest": np.zeros(len(frame)), "autoencoder": score, "gmm": score * 0.5}


@pytest.fixture(scope="module")
def calibration():
    benign = pd.DataFrame({"Tot size": np.random.default_rng(0).normal(1207, 55, 5000)})
    return BenignCalibration.fit(fake_oriented(benign))


def make_scorer(calibration, source="live"):
    return live_engine.LiveScorer(calibration, source=source, oriented_fn=fake_oriented,
                                  fill_fn=lambda frame: frame)


def stream_of(normal, flood):
    rng = random.Random(1)
    frames = [tcp_frame(rng.randint(900, 1514)) for _ in range(normal * 10)] + [icmp_frame()] * (flood * 10)
    return windows_from(frames)


def run_pump(windows, scorer, **kwargs):
    q = queue.Queue()
    for w in windows:
        q.put(w)
    q.put(None)
    events = []
    live_engine.pump(q, scorer, events.append, threading.Event(), emit_interval=0.0, batch_max=10, **kwargs)
    return events


def test_normal_traffic_stays_low_and_a_flood_turns_high_then_the_stream_ends_calm(calibration):
    events = run_pump(stream_of(normal=100, flood=100), make_scorer(calibration))
    levels = [e.risk_level for e in events]
    assert set(levels[2:10]) == {"Low"}                       # after 20 windows, before the flood
    assert "High" in levels[10:]                              # the flood fills the last 50 windows
    assert events[-2].risk_level == "High"
    assert events[-1].risk_level == "Low" and events[-1].final_score == 0.0      # calm at the end


def test_a_summary_event_has_the_documented_fields(calibration):
    scorer = make_scorer(calibration, source="pcap")
    scorer.process(windows_from([icmp_frame()] * 300))
    event = scorer.event()
    assert event.source == "pcap" and event.protocol == "ICMP" and event.attack_category is None
    assert event.final_score == 1.0 and event.risk_level == "High"
    assert set(event.model_breakdown) == {"isolation_forest", "autoencoder", "gmm"}
    assert event.model_breakdown["isolation_forest"] == 0.0       # the fake forest never flags
    assert event.model_breakdown["autoencoder"] == 1.0
    assert scorer.windows_scored == 30
    assert scorer.event().flow_id != event.flow_id


def test_traffic_that_stops_clears_the_alert(calibration):
    q = queue.Queue()
    for w in windows_from([icmp_frame()] * 300):
        q.put(w)                                              # no end marker: the stream just goes quiet
    events, stop = [], threading.Event()
    worker = threading.Thread(target=live_engine.pump, args=(q, make_scorer(calibration), events.append, stop),
                              kwargs=dict(emit_interval=0.0, idle_after=0.3, batch_max=10), daemon=True)
    worker.start()
    time.sleep(1.0)
    stop.set()
    worker.join(timeout=2)
    assert any(e.risk_level == "High" for e in events)
    assert events[-1].risk_level == "Low" and events[-1].final_score == 0.0


def test_the_reader_turns_a_capture_into_windows(tmp_path):
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for i in range(100):
            writer.writepkt(tcp_frame(1000), ts=1000.0 + i * 0.01)
    q, stats = queue.Queue(), {}
    live_engine.reader(lambda: live_engine.paced(read_pcap(path), speed=1e6), q, threading.Event(), stats)
    items = []
    while True:
        item = q.get(timeout=2)
        if item is None:
            break
        items.append(item)
    assert len(items) == 10 and not stats


def test_paced_playback_keeps_the_recorded_rhythm():
    packets = [(100.0 + i * 0.05, b"x") for i in range(5)]       # 0.2 s of traffic
    started = time.monotonic()
    out = list(live_engine.paced(packets, speed=1.0))
    elapsed = time.monotonic() - started
    assert len(out) == 5 and 0.15 < elapsed < 0.6
    started = time.monotonic()
    list(live_engine.paced(packets, speed=100.0))
    assert time.monotonic() - started < 0.1


def test_a_bad_playback_file_is_reported_at_once():
    import asyncio
    with pytest.raises(FileNotFoundError):
        asyncio.run(live_engine.run_playback("/nonexistent/file.pcap"))
