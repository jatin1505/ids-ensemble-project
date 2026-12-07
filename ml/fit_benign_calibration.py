"""
ml/fit_benign_calibration.py

Builds the benign calibration used by the live rule (ensemble/calibrated_rule.py): for each
model, the sorted anomaly scores of the BENIGN validation rows, plus the thresholds that flag
5% of benign windows. Run once, after  python ml/export_split_scores.py :

    python ml/fit_benign_calibration.py

Output: ml/saved_models/benign_calibration.npz  (git-ignored, like the models)

The numbers it prints are in-sample for the benign rows (they are the calibration data), so
they only confirm the budget. The honest, held-out figures come from ml/evaluate_combiners.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np

from config import SAVED_MODELS_DIR
from ensemble.calibrated_rule import MODELS, BenignCalibration
from evaluate_combiners import anomaly_oriented, group_of, load_scores


def main():
    scores_path = SAVED_MODELS_DIR / "split_raw_scores.npz"
    if not scores_path.exists():
        sys.exit(f"{scores_path} not found. Create it with:  python ml/export_split_scores.py")
    raw, labels = load_scores(scores_path, "val")
    oriented = anomaly_oriented(raw)
    group = group_of(labels)

    calibration = BenignCalibration.fit({m: oriented[m][group == 0] for m in MODELS})
    out = SAVED_MODELS_DIR / "benign_calibration.npz"
    calibration.save(out)
    print(f"Saved {out} from {int((group == 0).sum()):,} benign validation rows.\n")

    flags = calibration.flags(oriented)
    print(f"Share of windows flagged (budget {calibration.budget:.0%}):")
    print(f"{'rule / model':<22}{'benign':>9}{'window-10':>11}{'window-100':>12}")
    for key in ("decision",) + MODELS:
        f = flags[key]
        print(f"{key:<22}{f[group == 0].mean():>9.1%}{f[group == 1].mean():>11.1%}{f[group == 2].mean():>12.1%}")
    print("\n'decision' is the rule used for alerts (autoencoder or GMM). The isolation forest row is "
          "shown for comparison only.")


if __name__ == "__main__":
    main()
