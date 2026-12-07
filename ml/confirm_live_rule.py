"""
ml/confirm_live_rule.py

CONFIRMS the live alert rule on an ordered lab session. It changes nothing: the rule and its
thresholds were chosen on replay validation data (docs/DECISIONS.md #21, #22).

    python ml/confirm_live_rule.py data/live/session2/windows.csv

For every lab phase it prints how many windows the rule flags, and what alert level a rolling
view of the last 50 windows would show over time (the share of time spent Low, Medium, High).
The windows are in capture order, so this tests the one thing the replay data cannot: that
neighbouring windows are correlated, which makes the rolling share noisier than a coin-toss
model predicts.

What to look for: the normal phases should be almost all Low; every flood phase should be
mostly High. The port scan is the hard case.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd

from backend import model_runtime
from ensemble.calibrated_rule import (
    MODELS, N_WINDOWS, BenignCalibration, levels_for_shares, rolling_shares)

PHASE_ORDER = ["normal_light", "normal_busy", "http_flood", "syn_flood", "udp_flood",
               "icmp_flood", "port_scan"]
CHUNK = 5000


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("windows_csv", type=Path)
    args = parser.parse_args()

    windows = pd.read_csv(args.windows_csv)
    windows = windows[windows["phase"] != "unlabeled"].reset_index(drop=True)
    if windows.empty:
        sys.exit("No labeled windows. Did you pass --phases to live.extract_pcap?")

    calibration = BenignCalibration.load(model_runtime.MODELS_DIR / "benign_calibration.npz")
    model_runtime.load_runtime()
    filled = model_runtime.fill_neutralized(windows)
    parts = [model_runtime.oriented_scores(filled.iloc[i:i + CHUNK]) for i in range(0, len(filled), CHUNK)]
    oriented = {m: np.concatenate([p[m] for p in parts]) for m in MODELS}
    flags = calibration.flags(oriented)

    phases = [p for p in PHASE_ORDER if p in set(windows["phase"])]
    phases += sorted(set(windows["phase"]) - set(phases))
    print(f"Rule: flag a window at the {calibration.budget:.0%} benign budget; alert level from the share "
          f"flagged among the last {N_WINDOWS} windows.\n")
    print(f"{'phase':<14}{'windows':>9}{'flagged':>9} |{'time Low':>10}{'Medium':>8}{'High':>7} |"
          f"{'IF':>6}{'AE':>6}{'GMM':>6}  (share each model flags)")
    for phase in phases:
        mask = (windows["phase"] == phase).to_numpy()
        order = np.argsort(windows["ts_start"].to_numpy()[mask], kind="stable")
        decision = flags["decision"][mask][order]
        levels = levels_for_shares(rolling_shares(decision))
        if len(levels):
            low, med, high = (np.mean(levels == lvl) for lvl in ("Low", "Medium", "High"))
            time_cols = f"{low:>10.0%}{med:>8.0%}{high:>7.0%}"
        else:
            time_cols = f"{'n/a':>10}{'':>8}{'':>7}"
        per_model = "".join(f"{flags[m][mask].mean():>6.0%}" for m in MODELS)
        print(f"{phase:<14}{mask.sum():>9,}{decision.mean():>9.1%} |{time_cols} |{per_model}")


if __name__ == "__main__":
    main()
