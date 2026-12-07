"""
ensemble/calibrated_rule.py

The rule chosen on replay VALIDATION data (docs/DECISIONS.md #21 and #22) for turning model
scores into alerts. It replaces averaging three normalized scores, which let the weakest
model (the isolation forest) decide the outcome.

Step 1, per window. For the autoencoder and the GMM, ask how rare the window's score is
among BENIGN windows: the "surprise" is -log10 of the fraction of benign windows that score
at least as high (1 in 1,000 gives 3). A window is FLAGGED when the larger of the two
surprises passes the threshold that would flag 5% of benign windows. The isolation forest is
not part of the decision (on our data it adds nothing), but its own 5% flag is kept so the
dashboard can show what it thinks.

Step 2, over time. One window says little, and showing the worst of many windows would flag
normal traffic almost always (87% for the worst of 40 windows at a 5% budget). The alert level
is therefore read from the SHARE of flagged windows among the last 50:
    Medium at 8 of 50 or more,  High at 25 of 50 or more,  Low below that,
and Low while fewer than 20 windows have been seen. If windows were independent, normal
traffic would reach Medium in 0.3% of readings and High essentially never. Real windows are
correlated (a connection setup makes several unusual windows in a row), so this is CHECKED
on the lab's ordered normal traffic (ml/confirm_live_rule.py), not assumed.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path

import numpy as np

MODELS = ("isolation_forest", "autoencoder", "gmm")
DECISION_MODELS = ("autoencoder", "gmm")
BUDGET = 0.05            # fraction of benign windows that get flagged

N_WINDOWS = 50           # how many recent windows an alert level is read from
MIN_WINDOWS = 20         # below this many windows the level stays Low
MEDIUM_SHARE = 8 / 50
HIGH_SHARE = 25 / 50


def surprise(sorted_benign: np.ndarray, x) -> np.ndarray:
    """-log10 of the fraction of benign rows that score at least as high as x."""
    n = len(sorted_benign)
    at_least = n - np.searchsorted(sorted_benign, np.asarray(x, dtype=float), side="left")
    return -np.log10((1.0 + at_least) / (n + 1.0))


class BenignCalibration:
    """Benign score tables and the thresholds derived from them."""

    def __init__(self, sorted_scores: dict, window_threshold: float, model_thresholds: dict,
                 budget: float = BUDGET):
        self.sorted_scores = sorted_scores
        self.window_threshold = float(window_threshold)
        self.model_thresholds = {m: float(v) for m, v in model_thresholds.items()}
        self.budget = float(budget)

    @classmethod
    def fit(cls, benign_oriented: dict, budget: float = BUDGET) -> "BenignCalibration":
        """benign_oriented: {model: scores of benign windows, higher = more anomalous}."""
        sorted_scores = {m: np.sort(np.asarray(benign_oriented[m], dtype=float)) for m in MODELS}
        thresholds = {m: np.quantile(sorted_scores[m], 1.0 - budget) for m in MODELS}
        calibration = cls(sorted_scores, 0.0, thresholds, budget)
        combined = calibration.window_score(benign_oriented)
        calibration.window_threshold = float(np.quantile(combined, 1.0 - budget))
        return calibration

    def window_score(self, oriented: dict) -> np.ndarray:
        """The larger of the autoencoder's and the GMM's surprise, per window."""
        return np.max([surprise(self.sorted_scores[m], oriented[m]) for m in DECISION_MODELS], axis=0)

    def flags(self, oriented: dict) -> dict:
        """{"decision": the rule's flag, <model>: that model's own 5% flag}, boolean arrays."""
        out = {"decision": self.window_score(oriented) > self.window_threshold}
        for m in MODELS:
            out[m] = np.asarray(oriented[m], dtype=float) > self.model_thresholds[m]
        return out

    def save(self, path) -> None:
        np.savez(path, window_threshold=self.window_threshold, budget=self.budget,
                 **{f"sorted_{m}": self.sorted_scores[m] for m in MODELS},
                 **{f"threshold_{m}": self.model_thresholds[m] for m in MODELS})

    @classmethod
    def load(cls, path) -> "BenignCalibration":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"Missing {path}. Create it with:  python ml/fit_benign_calibration.py")
        data = np.load(path)
        return cls({m: data[f"sorted_{m}"] for m in MODELS}, float(data["window_threshold"]),
                   {m: float(data[f"threshold_{m}"]) for m in MODELS}, float(data["budget"]))


def level_for_share(share: float, n_windows: int) -> str:
    if n_windows < MIN_WINDOWS:
        return "Low"
    if share >= HIGH_SHARE:
        return "High"
    if share >= MEDIUM_SHARE:
        return "Medium"
    return "Low"


def rolling_shares(flags, n: int = N_WINDOWS) -> np.ndarray:
    """Share of flagged windows in every full run of n consecutive windows (for offline checks)."""
    flags = np.asarray(flags, dtype=float)
    if len(flags) < n:
        return np.array([])
    return np.convolve(flags, np.ones(n) / n, mode="valid")


def levels_for_shares(shares) -> np.ndarray:
    shares = np.asarray(shares, dtype=float)
    return np.where(shares >= HIGH_SHARE, "High", np.where(shares >= MEDIUM_SHARE, "Medium", "Low"))


class RollingAlert:
    """The flags of the last N windows, and the alert level they add up to."""

    def __init__(self, n_windows: int = N_WINDOWS):
        self._flags = {k: deque(maxlen=n_windows) for k in ("decision",) + MODELS}

    def add(self, flags: dict) -> None:
        for key, values in flags.items():
            self._flags[key].extend(bool(v) for v in values)

    def reset(self) -> None:
        for d in self._flags.values():
            d.clear()

    def __len__(self) -> int:
        return len(self._flags["decision"])

    def state(self):
        """(share of flagged windows, level, {model: share that model flags})."""
        n = len(self)
        if n == 0:
            return 0.0, "Low", {m: 0.0 for m in MODELS}
        share = sum(self._flags["decision"]) / n
        return share, level_for_share(share, n), {m: sum(self._flags[m]) / n for m in MODELS}
