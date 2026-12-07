"""
tests/test_model_runtime_live.py

Covers the live additions to backend/model_runtime.py: filling the neutralized
features, scoring many rows at once, and stamping the event source.

The tests use tiny FAKE models (simple formulas) in place of the real isolation
forest, autoencoder and GMM, so they run in milliseconds and need neither
TensorFlow nor the trained model files. They check the plumbing: that a batch
gives exactly the same answers as scoring row by row, that NaN is never scored,
and that the source marker is set. Whether the real models score live traffic
sensibly is a separate question, answered by ml/score_live_windows.py.

Run from the project root:
    python -m pytest tests/test_model_runtime_live.py
"""
import json

import dpkt
import numpy as np
import pandas as pd
import pytest

from backend import model_runtime
from ensemble.score_normalization import ScoreNormalizer
from live.feature_extractor import FEATURE_COLUMNS, NEUTRALIZED, extract_windows


# ---------------------------------------------------------------- fake models
class FakeScaler:
    def transform(self, X):
        return X / 100.0


class FakeIsolationForest:
    def decision_function(self, X):
        return -X[:, 0]                      # lower = more anomalous, like the real one


class FakeAutoencoder:
    def predict(self, X, batch_size=None, verbose=0):
        return np.zeros_like(X)              # so the reconstruction error is mean(X squared)


class FakeGMM:
    def score_samples(self, X):
        return -np.abs(X).sum(axis=1)        # lower = more anomalous (log-likelihood-like)


def fake_raw_scores(features):
    return {
        "isolation_forest": FakeIsolationForest().decision_function(features),
        "autoencoder": np.mean(np.square(features), axis=1),
        "gmm": FakeGMM().score_samples(features),
    }


def make_rows(n=20, seed=0):
    rng = np.random.default_rng(seed)
    return pd.DataFrame(rng.uniform(0, 100, size=(n, 46)), columns=FEATURE_COLUMNS)


@pytest.fixture
def fake_runtime(monkeypatch):
    calibration = FakeScaler().transform(make_rows(500, seed=99).to_numpy())
    normalizer = ScoreNormalizer().fit(fake_raw_scores(calibration))
    runtime = {
        "scaler": FakeScaler(),
        "feature_columns": list(FEATURE_COLUMNS),
        "isolation_forest": FakeIsolationForest(),
        "autoencoder": FakeAutoencoder(),
        "gmm": FakeGMM(),
        "normalizer": normalizer,
    }
    monkeypatch.setattr(model_runtime, "_runtime", runtime)
    return runtime


FILL = {name: 7.0 for name in NEUTRALIZED}


# ---------------------------------------------------------------- fill_neutralized
def test_fill_replaces_nan_in_neutralized_columns_only_for_a_series():
    s = pd.Series(np.arange(46.0), index=FEATURE_COLUMNS)
    s[NEUTRALIZED] = np.nan
    filled = model_runtime.fill_neutralized(s, FILL)
    assert (filled[NEUTRALIZED] == 7.0).all()
    others = [c for c in FEATURE_COLUMNS if c not in NEUTRALIZED]
    assert (filled[others] == s[others]).all()
    assert s[NEUTRALIZED].isna().all()                 # the input is not modified


def test_fill_keeps_real_values_in_neutralized_columns():
    # A replay row already has real numbers there: they must pass through unchanged.
    s = pd.Series(np.arange(46.0), index=FEATURE_COLUMNS)
    filled = model_runtime.fill_neutralized(s, FILL)
    assert filled.equals(s)


def test_fill_works_on_a_dataframe():
    df = make_rows(5)
    df.loc[:, NEUTRALIZED] = np.nan
    filled = model_runtime.fill_neutralized(df, FILL)
    assert filled[NEUTRALIZED].to_numpy().min() == filled[NEUTRALIZED].to_numpy().max() == 7.0
    assert not filled.isna().any().any()


def test_fill_rejects_other_types():
    with pytest.raises(TypeError):
        model_runtime.fill_neutralized([1.0, 2.0], FILL)


# ---------------------------------------------------------------- load_fill_values
def test_fill_file_is_validated(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(FILL))
    assert model_runtime.load_fill_values(good) == FILL

    missing_one = tmp_path / "missing.json"
    missing_one.write_text(json.dumps({k: v for k, v in FILL.items() if k != "IAT"}))
    with pytest.raises(ValueError, match="IAT"):
        model_runtime.load_fill_values(missing_one)

    not_finite = tmp_path / "nan.json"
    not_finite.write_text(json.dumps({**FILL, "Number": float("nan")}))
    with pytest.raises(ValueError, match="Number"):
        model_runtime.load_fill_values(not_finite)

    with pytest.raises(FileNotFoundError):
        model_runtime.load_fill_values(tmp_path / "nope.json")


# ---------------------------------------------------------------- scoring
def test_a_batch_gives_the_same_answers_as_scoring_row_by_row(fake_runtime):
    # The models work in float32, so the two paths can differ by rounding (about 1e-8);
    # 1e-6 is far below anything that could change a risk level.
    rows = make_rows(15)
    ids = [f"w{i}" for i in range(15)]
    batch = model_runtime.score_batch(rows, flow_ids=ids, timestamps=list(range(15)))
    for i in range(15):
        single = model_runtime.score_flow(rows.iloc[i], flow_id=ids[i], timestamp=float(i))
        assert batch[i].final_score == pytest.approx(single.final_score, abs=1e-6)
        assert batch[i].risk_level == single.risk_level
        for name, value in single.model_breakdown.items():
            assert batch[i].model_breakdown[name] == pytest.approx(value, abs=1e-6)


def test_scores_are_in_range_and_cover_all_risk_levels_on_varied_input(fake_runtime):
    events = model_runtime.score_batch(
        make_rows(400, seed=5), flow_ids=[str(i) for i in range(400)], timestamps=[0.0] * 400)
    assert all(0.0 <= e.final_score <= 1.0 for e in events)
    assert {e.risk_level for e in events} >= {"Low", "High"}
    assert all(set(e.model_breakdown) == {"isolation_forest", "autoencoder", "gmm"} for e in events)


def test_events_carry_source_ids_and_metadata(fake_runtime):
    rows = make_rows(3)
    live = model_runtime.score_batch(
        rows, flow_ids=["a", "b", "c"], timestamps=[1.0, 2.0, 3.0], source="live",
        protocols=["TCP", "UDP", None], attack_categories=[None, "syn_flood", "icmp_flood"])
    assert [e.source for e in live] == ["live"] * 3
    assert [e.flow_id for e in live] == ["a", "b", "c"]
    assert [e.timestamp for e in live] == [1.0, 2.0, 3.0]
    assert [e.protocol for e in live] == ["TCP", "UDP", None]
    assert [e.attack_category for e in live] == [None, "syn_flood", "icmp_flood"]

    replay = model_runtime.score_batch(rows, flow_ids=["a", "b", "c"], timestamps=[1, 2, 3])
    assert [e.source for e in replay] == ["replay"] * 3          # the default


def test_score_flow_defaults_to_replay_and_accepts_live(fake_runtime):
    row = make_rows(1).iloc[0]
    assert model_runtime.score_flow(row, flow_id="x", timestamp=1.0).source == "replay"
    assert model_runtime.score_flow(row, flow_id="x", timestamp=1.0, source="live").source == "live"


def test_nan_is_never_scored(fake_runtime):
    rows = make_rows(3)
    rows.loc[1, "IAT"] = np.nan
    with pytest.raises(ValueError, match="fill_neutralized"):
        model_runtime.score_batch(rows, flow_ids=["a", "b", "c"], timestamps=[0, 0, 0])


def test_bad_arguments_are_rejected(fake_runtime):
    rows = make_rows(3)
    with pytest.raises(ValueError, match="source"):
        model_runtime.score_batch(rows, flow_ids=["a", "b", "c"], timestamps=[0, 0, 0], source="simulated")
    with pytest.raises(ValueError, match="flow_ids"):
        model_runtime.score_batch(rows, flow_ids=["a"], timestamps=[0, 0, 0])
    with pytest.raises(ValueError, match="missing required features"):
        model_runtime.score_batch(rows.drop(columns=["Std"]), flow_ids=["a", "b", "c"], timestamps=[0, 0, 0])
    with pytest.raises(ValueError, match="source"):
        model_runtime.score_flow(rows.iloc[0], flow_id="x", timestamp=0.0, source="simulated")


def test_scoring_before_load_raises(monkeypatch):
    monkeypatch.setattr(model_runtime, "_runtime", None)
    with pytest.raises(RuntimeError, match="load_runtime"):
        model_runtime.normalized_scores(make_rows(1))
    with pytest.raises(RuntimeError, match="load_runtime"):
        model_runtime.score_flow(make_rows(1).iloc[0], flow_id="x", timestamp=0.0)


def test_oriented_scores_flip_the_sign_of_the_lower_is_anomalous_models(fake_runtime):
    rows = make_rows(6)
    oriented = model_runtime.oriented_scores(rows)
    raw = fake_raw_scores(FakeScaler().transform(rows.to_numpy()).astype("float32"))
    assert np.allclose(oriented["isolation_forest"], -raw["isolation_forest"], atol=1e-4)
    assert np.allclose(oriented["autoencoder"], raw["autoencoder"], atol=1e-4)
    assert np.allclose(oriented["gmm"], -raw["gmm"], atol=1e-4)


def test_pcap_is_an_accepted_source(fake_runtime):
    events = model_runtime.score_batch(make_rows(2), flow_ids=["a", "b"], timestamps=[0, 0], source="pcap")
    assert [e.source for e in events] == ["pcap", "pcap"]


# ---------------------------------------------------------------- end to end with the extractor
def test_an_extracted_window_can_be_filled_and_scored_as_live(fake_runtime):
    def frame(length):
        tcp = dpkt.tcp.TCP(sport=40000, dport=443, flags=dpkt.tcp.TH_ACK, data=b"x" * (length - 54))
        ip = dpkt.ip.IP(src=b"\xc0\xa8\x4d\x14", dst=b"\xc0\xa8\x4d\x0a", p=dpkt.ip.IP_PROTO_TCP,
                        ttl=64, data=tcp)
        ip.len = len(ip)
        return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x02" * 6,
                                            type=dpkt.ethernet.ETH_TYPE_IP, data=ip))

    packets = [(1000.0 + i * 0.01, frame(60 + i)) for i in range(20)]
    windows = list(extract_windows(packets))
    assert len(windows) == 2
    assert windows[0].features[NEUTRALIZED].isna().all()           # the extractor leaves these empty

    rows = pd.DataFrame([w.features for w in windows])
    filled = model_runtime.fill_neutralized(rows, FILL)
    events = model_runtime.score_batch(
        filled, flow_ids=["w0", "w1"], timestamps=[w.ts_end for w in windows], source="live")
    assert [e.source for e in events] == ["live", "live"]
    assert all(0.0 <= e.final_score <= 1.0 for e in events)
