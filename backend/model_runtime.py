"""Load frozen model artifacts once and score CICIoT2023-style rows.

Three ways to score, from simplest to most general:

  score_flow(row, ...)        one raw CSV row  -> one RiskEvent. The replay path;
                              behavior unchanged apart from the optional `source`.
  score_batch(rows, ...)      many rows at once -> a list of RiskEvent. The live path.
                              Scoring one row at a time costs about 100 ms (one call into
                              the autoencoder per row); a batch costs a small fraction of
                              that per row, which a live flood needs.
  normalized_scores(rows)     the lower-level step both build on: a DataFrame in,
                              {model name: array of normalized 0-1 scores} out.

Live rows come from live/feature_extractor.py. 13 of their 46 features cannot be
reproduced from packets and are left NaN there. fill_neutralized() replaces them with
their benign-training medians from live/live_fill_values.json, exactly as the
ablation experiments did (docs/DECISIONS.md #16). Nothing here invents values: a NaN
that is still present at scoring time raises an error instead of being scored.

TensorFlow is imported inside load_runtime(), so importing this module (for the
pure-Python helpers and their unit tests) does not need TensorFlow.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

import joblib
import numpy as np
import pandas as pd

from ensemble.risk_engine import build_risk_event
from ensemble.score_normalization import SCORE_DIRECTION, ScoreNormalizer
from shared.schemas import RiskEvent

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "ml" / "saved_models"
FILL_VALUES_PATH = ROOT / "live" / "live_fill_values.json"

VALID_SOURCES = ("replay", "live", "pcap")
BATCH_SIZE = 1024   # rows per call into the autoencoder

_runtime: dict[str, object] | None = None
_fill_values: dict[str, float] | None = None


def load_runtime() -> None:
    """Load all immutable artifacts required for live inference exactly once."""
    global _runtime
    if _runtime is not None:
        return

    required = (
        "scaler.joblib", "feature_columns.json", "isolation_forest.joblib",
        "autoencoder.keras", "gmm.joblib", "norm_bounds.json",
    )
    missing = [name for name in required if not (MODELS_DIR / name).exists()]
    if missing:
        raise FileNotFoundError(
            "Cannot start replay: missing trained artifacts in "
            f"{MODELS_DIR}: {', '.join(missing)}"
        )

    from tensorflow import keras  # imported here: slow, and not needed by the helpers below

    _runtime = {
        "scaler": joblib.load(MODELS_DIR / "scaler.joblib"),
        "feature_columns": json.loads((MODELS_DIR / "feature_columns.json").read_text()),
        "isolation_forest": joblib.load(MODELS_DIR / "isolation_forest.joblib"),
        "autoencoder": keras.models.load_model(MODELS_DIR / "autoencoder.keras"),
        "gmm": joblib.load(MODELS_DIR / "gmm.joblib"),
        "normalizer": ScoreNormalizer.load(MODELS_DIR / "norm_bounds.json"),
    }


def _require_runtime() -> dict[str, object]:
    if _runtime is None:
        raise RuntimeError("Runtime is not loaded; call load_runtime() first.")
    return _runtime


def _check_source(source: str) -> None:
    if source not in VALID_SOURCES:
        raise ValueError(f"source must be one of {VALID_SOURCES}, got {source!r}")


# ---------------------------------------------------------------- live: filling
def load_fill_values(path: str | Path | None = None) -> dict[str, float]:
    """The benign-median fill value of each feature the extractor cannot compute.

    Reads live/live_fill_values.json (written by ml/export_live_fill_values.py) and
    checks it holds every feature in live.feature_extractor.NEUTRALIZED with a finite
    number. With no argument the result is cached."""
    global _fill_values
    if path is None and _fill_values is not None:
        return _fill_values

    source_path = Path(path) if path is not None else FILL_VALUES_PATH
    if not source_path.exists():
        raise FileNotFoundError(
            f"Missing {source_path}. Create it with:  python ml/export_live_fill_values.py"
        )
    values = {name: float(value) for name, value in json.loads(source_path.read_text()).items()}

    from live.feature_extractor import NEUTRALIZED  # imported here: replay-only runs do not need it

    missing = [name for name in NEUTRALIZED if name not in values]
    if missing:
        raise ValueError(f"{source_path} is missing fill values for: {missing}")
    not_finite = [name for name, value in values.items() if not np.isfinite(value)]
    if not_finite:
        raise ValueError(f"{source_path} has non-finite fill values for: {not_finite}")

    if path is None:
        _fill_values = values
    return values


def fill_neutralized(features, fill_values: dict[str, float] | None = None):
    """Replace NaN in the neutralized columns with their benign-median fill values.

    Works on a Series (one window) or a DataFrame (many). Only NaN is replaced, so a
    replay row that already has real numbers in those columns passes through
    unchanged. Returns a copy."""
    values = fill_values if fill_values is not None else load_fill_values()
    if isinstance(features, pd.Series):
        filled = features.copy()
        for name, value in values.items():
            if name in filled.index and pd.isna(filled[name]):
                filled[name] = value
        return filled
    if isinstance(features, pd.DataFrame):
        filled = features.copy()
        for name, value in values.items():
            if name in filled.columns:
                filled[name] = filled[name].fillna(value)
        return filled
    raise TypeError(f"expected a pandas Series or DataFrame, got {type(features).__name__}")


# ---------------------------------------------------------------- scoring
def _raw_scores(rows: pd.DataFrame) -> dict[str, np.ndarray]:
    """Raw, unnormalized model outputs for many rows. Rows must hold all 46 features with no
    NaN or infinity: call fill_neutralized() first for live rows."""
    runtime = _require_runtime()
    feature_columns: list[str] = runtime["feature_columns"]  # type: ignore[assignment]

    missing_features = [column for column in feature_columns if column not in rows.columns]
    if missing_features:
        raise ValueError(f"Rows are missing required features: {missing_features[:5]}")

    raw_features = rows[feature_columns].to_numpy(dtype="float64")
    finite_columns = np.isfinite(raw_features).all(axis=0)
    if not finite_columns.all():
        bad = [column for column, ok in zip(feature_columns, finite_columns) if not ok]
        raise ValueError(
            f"Non-finite values in features {bad[:5]}. Live rows need fill_neutralized() first."
        )

    features = runtime["scaler"].transform(raw_features).astype("float32")  # type: ignore[union-attr]
    reconstruction = runtime["autoencoder"].predict(  # type: ignore[union-attr]
        features, batch_size=BATCH_SIZE, verbose=0
    )
    return {
        "isolation_forest": runtime["isolation_forest"].decision_function(features),  # type: ignore[union-attr]
        "autoencoder": np.mean(np.square(features - reconstruction), axis=1),
        "gmm": runtime["gmm"].score_samples(features),  # type: ignore[union-attr]
    }


def normalized_scores(rows: pd.DataFrame) -> dict[str, np.ndarray]:
    """Score many rows at once. Returns {model name: normalized 0-1 scores, one per row},
    where 1 always means "more anomalous" (sign-corrected and scaled by the frozen
    normalizer). This is the replay path's scoring (ensemble/risk_engine.py)."""
    runtime = _require_runtime()
    normalizer: ScoreNormalizer = runtime["normalizer"]  # type: ignore[assignment]
    return normalizer.transform(_raw_scores(rows))


def oriented_scores(rows: pd.DataFrame) -> dict[str, np.ndarray]:
    """Raw scores with the sign of the "lower = more anomalous" models flipped, so that for
    every model higher means more anomalous and no scaling or clipping is applied. This is
    what the live rule calibrates against benign data (ensemble/calibrated_rule.py)."""
    raw = _raw_scores(rows)
    return {m: (-v if SCORE_DIRECTION[m] == "lower_is_anomalous" else v) for m, v in raw.items()}


def score_batch(
    rows: pd.DataFrame,
    *,
    flow_ids: Sequence[str],
    timestamps: Sequence[float],
    source: str = "replay",
    protocols: Sequence[str | None] | None = None,
    attack_categories: Sequence[str | None] | None = None,
) -> list[RiskEvent]:
    """Return one normalized and fused RiskEvent per row, in row order.

    `source` is "replay" or "live" and is stamped on every event, so a live event can
    never be mistaken for a replayed one (docs/DECISIONS.md #20)."""
    _check_source(source)
    n = len(rows)
    for name, values in (("flow_ids", flow_ids), ("timestamps", timestamps),
                         ("protocols", protocols), ("attack_categories", attack_categories)):
        if values is not None and len(values) != n:
            raise ValueError(f"{name} has {len(values)} entries for {n} rows")

    scores = normalized_scores(rows)
    events = []
    for i in range(n):
        event = build_risk_event(
            flow_id=flow_ids[i],
            timestamp=float(timestamps[i]),
            normalized_scores={name: float(values[i]) for name, values in scores.items()},
            protocol=protocols[i] if protocols is not None else None,
            attack_category=attack_categories[i] if attack_categories is not None else None,
        )
        events.append(event.model_copy(update={"source": source}))
    return events


def score_flow(
    row: pd.Series,
    *,
    flow_id: str,
    timestamp: float,
    protocol: str | None = None,
    attack_category: str | None = None,
    source: str = "replay",
) -> RiskEvent:
    """Return a normalized and fused risk event for one raw CSV row."""
    _check_source(source)
    runtime = _require_runtime()

    feature_columns: list[str] = runtime["feature_columns"]  # type: ignore[assignment]
    missing_features = [column for column in feature_columns if column not in row.index]
    if missing_features:
        raise ValueError(f"Flow is missing required features: {missing_features[:5]}")

    raw_features = row.loc[feature_columns].to_numpy(dtype="float64").reshape(1, -1)
    scaler = runtime["scaler"]
    features = scaler.transform(raw_features).astype("float32")  # type: ignore[union-attr]
    if_model = runtime["isolation_forest"]
    autoencoder = runtime["autoencoder"]
    gmm = runtime["gmm"]
    normalizer: ScoreNormalizer = runtime["normalizer"]  # type: ignore[assignment]

    reconstruction = autoencoder.predict(features, verbose=0)  # type: ignore[union-attr]
    raw_scores = {
        "isolation_forest": float(if_model.decision_function(features)[0]),  # type: ignore[union-attr]
        "autoencoder": float(np.mean(np.square(features - reconstruction))),
        "gmm": float(gmm.score_samples(features)[0]),  # type: ignore[union-attr]
    }
    event = build_risk_event(
        flow_id=flow_id,
        timestamp=timestamp,
        normalized_scores=normalizer.transform(raw_scores),
        protocol=protocol,
        attack_category=attack_category,
    )
    return event.model_copy(update={"source": source})
