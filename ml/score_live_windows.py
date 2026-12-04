"""
ml/score_live_windows.py

The first look at the question the whole live extension is for: do the frozen
models, fed with features extracted from our own lab capture, tell normal
traffic from attack-style traffic?

Input:  the windows CSV written by `python -m live.extract_pcap ... --phases ...`
        (the 46 feature columns, with the 13 unreproducible ones empty, plus
        ts_start, ts_end, n_packets and phase)
What it does: fills the 13 empty features with their benign-median values
        (live/live_fill_values.json), scores every window with the saved
        isolation forest, autoencoder and GMM in batches, fuses the three scores
        with ensemble/risk_engine.py, and summarizes by lab phase.

Run from the project root:

    python ml/score_live_windows.py data/live/session1/windows.csv
    python ml/score_live_windows.py data/live/session1/windows.csv --out data/live/session1/scored.csv

What it prints:
  1. For every phase: how many windows, the mean and median fused score, and the
     share of windows rated Low, Medium and High at the CURRENT thresholds, plus
     the mean normalized score of each of the three models.
  2. ROC-AUC of each score, normal phases against each attack phase. AUC does not
     depend on any threshold, so it is the fairest single number for "does this
     score separate the two kinds of traffic".

How to read it (docs/DECISIONS.md #13, #18):
  - This is lab traffic, scored by models trained on IoT traffic, with a
    threshold calibrated on replay data that is 97.7% attacks. Expect many
    normal windows to be rated Medium: at replay time 40% of benign rows are.
    A high flagged share on normal traffic is therefore NOT by itself a sign of
    a bug; a large GAP between normal and attack phases is the result to look for.
  - The phases are not equally easy. Floods are very unlike normal traffic;
    the port scan and web-style traffic are harder (the replay AUC on
    non-flood attacks is only about 0.79).
  - These are results on a handful of lab phases, not accuracy on real traffic.
"""
import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from backend import model_runtime
from ensemble.risk_engine import LOW_MEDIUM_THRESHOLD, MEDIUM_HIGH_THRESHOLD, fuse

NORMAL_PHASES = ["normal_light", "normal_busy"]
PHASE_ORDER = ["normal_light", "normal_busy", "http_flood", "syn_flood",
               "udp_flood", "icmp_flood", "port_scan"]
MODELS = ["isolation_forest", "autoencoder", "gmm"]
CHUNK = 5000   # windows per call into the models


def score_windows(windows: pd.DataFrame) -> pd.DataFrame:
    """One row per window: its phase, the fused score, the risk level and the three model scores."""
    filled = model_runtime.fill_neutralized(windows)
    parts = [model_runtime.normalized_scores(filled.iloc[start:start + CHUNK])
             for start in range(0, len(filled), CHUNK)]
    scores = {m: np.concatenate([p[m] for p in parts]) for m in MODELS}
    final = np.asarray(fuse(scores))
    level = np.where(final >= MEDIUM_HIGH_THRESHOLD, "High",
                     np.where(final >= LOW_MEDIUM_THRESHOLD, "Medium", "Low"))
    return pd.DataFrame({
        "ts_start": windows["ts_start"].to_numpy(),
        "phase": windows["phase"].to_numpy(),
        "final_score": final,
        "risk_level": level,
        **{m: scores[m] for m in MODELS},
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("windows_csv", type=Path)
    parser.add_argument("--out", type=Path, help="also write every scored window to this CSV")
    args = parser.parse_args()

    windows = pd.read_csv(args.windows_csv)
    windows = windows[windows["phase"] != "unlabeled"].reset_index(drop=True)
    if windows.empty:
        sys.exit("No labeled windows. Did you pass --phases to live.extract_pcap?")

    print("Loading the models ...")
    model_runtime.load_runtime()
    print(f"Scoring {len(windows):,} windows ...")
    started = time.time()
    scored = score_windows(windows)
    elapsed = time.time() - started
    print(f"Scored {len(windows):,} windows in {elapsed:.1f} s ({len(windows) / max(elapsed, 1e-9):,.0f} windows/s)")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        scored.to_csv(args.out, index=False)
        print(f"Wrote {args.out}")

    phases = [p for p in PHASE_ORDER if p in set(scored["phase"])]
    phases += sorted(set(scored["phase"]) - set(phases))

    print(f"\nThresholds in use: Low/Medium {LOW_MEDIUM_THRESHOLD}, Medium/High {MEDIUM_HIGH_THRESHOLD}\n")
    print(f"{'phase':<14}{'windows':>9}{'mean':>8}{'median':>8}{'Low':>8}{'Medium':>8}{'High':>8}"
          f"   {'IF':>6}{'AE':>6}{'GMM':>6}")
    for phase in phases:
        g = scored[scored["phase"] == phase]
        share = {lvl: (g["risk_level"] == lvl).mean() for lvl in ("Low", "Medium", "High")}
        print(f"{phase:<14}{len(g):>9,}{g['final_score'].mean():>8.3f}{g['final_score'].median():>8.3f}"
              f"{share['Low']:>8.0%}{share['Medium']:>8.0%}{share['High']:>8.0%}"
              f"   {g['isolation_forest'].mean():>6.2f}{g['autoencoder'].mean():>6.2f}{g['gmm'].mean():>6.2f}")

    normal = scored[scored["phase"].isin(NORMAL_PHASES)]
    if normal.empty:
        print(f"\nNo windows from {NORMAL_PHASES}, so no comparison is possible.")
        return
    for p in NORMAL_PHASES:
        if (scored["phase"] == p).sum() == 0:
            print(f"\nWARNING: no windows for {p}. Was the phase log complete? "
                  f"(python3 lab/check_session.py shows what ran.)")

    print(f"\nNormal traffic rated Medium or High: {(normal['risk_level'] != 'Low').mean():.1%} "
          f"of {len(normal):,} windows (false-alarm rate at these thresholds)")

    print("\nROC-AUC, normal phases against each attack phase (0.5 = no separation, 1.0 = perfect):")
    print(f"{'attack phase':<14}{'fused':>8}   {'IF':>6}{'AE':>6}{'GMM':>6}")
    for phase in phases:
        if phase in NORMAL_PHASES:
            continue
        attack = scored[scored["phase"] == phase]
        both = pd.concat([normal, attack])
        y = (both["phase"] == phase).to_numpy().astype(int)
        aucs = {c: roc_auc_score(y, both[c].to_numpy()) for c in ["final_score"] + MODELS}
        print(f"{phase:<14}{aucs['final_score']:>8.3f}   "
              f"{aucs['isolation_forest']:>6.2f}{aucs['autoencoder']:>6.2f}{aucs['gmm']:>6.2f}")


if __name__ == "__main__":
    main()