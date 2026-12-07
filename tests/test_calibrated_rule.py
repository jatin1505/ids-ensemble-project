"""
tests/test_calibrated_rule.py

Covers ensemble/calibrated_rule.py: the benign-calibrated per-window flag, and the alert level
read from the share of flagged windows among the last 50. Synthetic scores only, so every
expected number can be checked on paper.

    python -m pytest tests/test_calibrated_rule.py
"""
import numpy as np
import pytest

from ensemble.calibrated_rule import (
    BUDGET, HIGH_SHARE, MEDIUM_SHARE, MIN_WINDOWS, N_WINDOWS, BenignCalibration, RollingAlert,
    level_for_share, levels_for_shares, rolling_shares, surprise)


def scores(n, shift=0.0, seed=0):
    rng = np.random.default_rng(seed)
    return {"isolation_forest": rng.normal(shift, 1.0, n),
            "autoencoder": rng.gamma(2.0, 1.0, n) + shift,
            "gmm": rng.normal(shift, 1.0, n)}


def test_surprise_is_minus_log10_of_the_share_of_benign_at_least_as_high():
    benign = np.sort(np.arange(1000.0))
    assert surprise(benign, [-1.0])[0] == pytest.approx(0.0)
    assert surprise(benign, [5000.0])[0] == pytest.approx(np.log10(1001))
    assert surprise(benign, [950.0])[0] == pytest.approx(1.3, abs=0.02)      # rarer than 5%


def test_the_flag_rate_on_new_benign_windows_matches_the_budget():
    calibration = BenignCalibration.fit(scores(40000, seed=1))
    flags = calibration.flags(scores(40000, seed=2))                           # held-out benign
    assert flags["decision"].mean() == pytest.approx(BUDGET, abs=0.012)


def test_clearly_unusual_windows_are_flagged():
    calibration = BenignCalibration.fit(scores(20000, seed=1))
    assert calibration.flags(scores(5000, shift=6.0, seed=3))["decision"].mean() > 0.95


def test_the_isolation_forest_does_not_change_the_decision_but_is_still_reported():
    calibration = BenignCalibration.fit(scores(20000, seed=1))
    window = scores(2000, seed=4)
    changed = dict(window, isolation_forest=window["isolation_forest"] + 50.0)
    a, b = calibration.flags(window), calibration.flags(changed)
    assert (a["decision"] == b["decision"]).all()
    assert b["isolation_forest"].all() and not a["isolation_forest"].all()


def test_save_and_load_round_trip(tmp_path):
    calibration = BenignCalibration.fit(scores(5000, seed=1))
    path = tmp_path / "calibration.npz"
    calibration.save(path)
    reloaded = BenignCalibration.load(path)
    window = scores(500, shift=1.0, seed=5)
    for key, value in calibration.flags(window).items():
        assert (value == reloaded.flags(window)[key]).all()


def test_a_missing_calibration_file_says_how_to_create_it(tmp_path):
    with pytest.raises(FileNotFoundError, match="fit_benign_calibration"):
        BenignCalibration.load(tmp_path / "nope.npz")


@pytest.mark.parametrize("share, n, level", [
    (0.0, 50, "Low"), (7 / 50, 50, "Low"), (8 / 50, 50, "Medium"), (24 / 50, 50, "Medium"),
    (25 / 50, 50, "High"), (1.0, 50, "High"), (1.0, MIN_WINDOWS - 1, "Low"), (1.0, MIN_WINDOWS, "High"),
])
def test_levels_follow_the_share_of_flagged_windows(share, n, level):
    assert level_for_share(share, n) == level


def flags_with(flagged, total=50):
    f = np.zeros(total, dtype=bool)
    f[:flagged] = True
    return {"decision": f, "isolation_forest": f, "autoencoder": f, "gmm": f}


def test_rolling_alert_reads_the_last_50_windows():
    alert = RollingAlert()
    alert.add(flags_with(0))
    assert alert.state()[1] == "Low"
    alert.reset()
    alert.add(flags_with(8))
    assert alert.state()[1] == "Medium" and alert.state()[0] == pytest.approx(8 / 50)
    alert.reset()
    alert.add(flags_with(25))
    assert alert.state()[1] == "High"


def test_old_windows_drop_out_and_a_short_history_stays_low():
    alert = RollingAlert()
    alert.add(flags_with(MIN_WINDOWS - 1, MIN_WINDOWS - 1))      # 19 windows, all flagged
    assert alert.state()[1] == "Low"
    alert.add(flags_with(N_WINDOWS, N_WINDOWS))                  # 50 flagged windows push the rest out
    assert alert.state()[1] == "High"
    alert.add(flags_with(0, N_WINDOWS))                          # 50 calm windows push those out
    assert alert.state() == (0.0, "Low", {"isolation_forest": 0.0, "autoencoder": 0.0, "gmm": 0.0})
    assert len(alert) == N_WINDOWS


def test_reset_empties_the_alert():
    alert = RollingAlert()
    alert.add(flags_with(30))
    alert.reset()
    assert len(alert) == 0 and alert.state()[:2] == (0.0, "Low")


def test_offline_helpers_agree_with_the_live_alert():
    flags = np.zeros(120, dtype=bool)
    flags[60:100] = True
    shares = rolling_shares(flags)
    assert len(shares) == 120 - N_WINDOWS + 1
    assert shares.max() == pytest.approx(40 / 50)
    levels = levels_for_shares(shares)
    assert levels[0] == "Low" and "Medium" in levels and "High" in levels
    assert HIGH_SHARE == 25 / 50 and MEDIUM_SHARE == 8 / 50
