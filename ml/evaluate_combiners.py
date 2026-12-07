"""
ml/evaluate_combiners.py

Phase A of docs/PLAN_LIVE_ENSEMBLE.md: which way of combining the three model
scores into one risk score works best, judged on REPLAY data, never on the lab.

Why this is needed. The current rule averages the three normalized scores with
equal weights. On the lab it rated 36% of normal traffic Medium and never High,
because the isolation forest (the weakest model) dominates the average. This
script compares alternatives on the validation split (and, once one is chosen,
on the test split with --split test).

Candidates:
  equal_mean       mean of the 3 normalized scores        (the current rule)
  AE+GMM mean      mean of the autoencoder and GMM only
  max normalized   largest of the 3 normalized scores
  tail: max of 3   BENIGN-CALIBRATED surprise, largest over the 3 models
  tail: mean of 3  same surprise, averaged
  tail: max AE,GMM same surprise, largest over the autoencoder and the GMM
  logistic         logistic regression on the 3 surprise values
  single: <model>  each model ALONE, scored the same way. These rows are what makes
                   "does the ensemble beat its parts?" (Objective 3) answerable.

"Surprise" is the idea behind decision D22. For each model, take its raw
anomaly score for a window and ask: what fraction of BENIGN windows scored at
least this high? If only 1 in 1,000 did, the surprise is 3 (= -log10 of the
fraction). Every model is then on the same scale, whatever its raw units, and a
threshold on the surprise IS a false-alarm budget: surprise above 1.3 means
"rarer than 5% of benign windows".

How it is evaluated (no peeking):
  - The benign rows are split in two halves. One half CALIBRATES (builds the
    surprise tables and sets the thresholds); the other half is held out and
    only MEASURES. The attack rows are split the same way; the logistic
    regression trains on the calibration half, everything is scored on the
    held-out half. This is repeated with different random splits.
  - AUC does not depend on any threshold.
  - For a false-alarm budget of 5% (and 1%), the threshold comes from the
    calibration benign rows, and the table shows the false-alarm rate it
    ACTUALLY produces on the held-out benign rows, and the share of attacks
    flagged, separately for window-10 and window-100 attacks (the window size
    follows the attack label: docs/DECISIONS.md #18).

Run from the project root, after  python ml/export_split_scores.py :

    python ml/evaluate_combiners.py                 # validation split: choose here
    python ml/evaluate_combiners.py --split test    # once chosen: report here

Choose on validation. Report on test. Never choose from the lab sessions;
they only CONFIRM (docs/DECISIONS.md, D21).
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

from config import BENIGN_LABEL, SAVED_MODELS_DIR, SEED
from ensemble.score_normalization import SCORE_DIRECTION, ScoreNormalizer

MODELS = ["isolation_forest", "autoencoder", "gmm"]
BUDGETS = (0.05, 0.01)

# Paper section 4: windows of 10 packets for BenignTraffic and these labels;
# every other label (all DDoS, DoS and Mirai types) uses windows of 100.
WINDOW_10_LABELS = [
    "Backdoor_Malware", "BrowserHijacking", "CommandInjection",
    "DictionaryBruteForce", "DNS_Spoofing", "MITM-ArpSpoofing",
    "Recon-HostDiscovery", "Recon-OSScan", "Recon-PingSweep", "Recon-PortScan",
    "SqlInjection", "Uploading_Attack", "VulnerabilityScan", "XSS",
]

COMBINERS = {
    "single: isolation_forest": lambda N, S: S["isolation_forest"],
    "single: autoencoder": lambda N, S: S["autoencoder"],
    "single: gmm": lambda N, S: S["gmm"],
    "equal_mean (current)": lambda N, S: np.mean([N[m] for m in MODELS], axis=0),
    "AE+GMM mean": lambda N, S: (N["autoencoder"] + N["gmm"]) / 2.0,
    "max normalized": lambda N, S: np.max([N[m] for m in MODELS], axis=0),
    "tail: max of 3": lambda N, S: np.max([S[m] for m in MODELS], axis=0),
    "tail: mean of 3": lambda N, S: np.mean([S[m] for m in MODELS], axis=0),
    "tail: max AE,GMM": lambda N, S: np.maximum(S["autoencoder"], S["gmm"]),
}


def load_scores(path: Path, split: str):
    data = np.load(path)
    raw = {m: data[f"{split}_{m}"].astype("float64") for m in MODELS}
    labels = data[f"{split}_y"].astype(str)
    return raw, labels


def group_of(labels):
    """0 = benign, 1 = window-10 attack, 2 = window-100 attack."""
    return np.where(labels == BENIGN_LABEL, 0,
                    np.where(np.isin(labels, WINDOW_10_LABELS), 1, 2))


def anomaly_oriented(raw):
    """Flip the sign of the models whose raw score runs 'lower = more anomalous',
    so that for every model higher means more anomalous (as score_normalization.py does)."""
    return {m: (-v if SCORE_DIRECTION[m] == "lower_is_anomalous" else v) for m, v in raw.items()}


def surprise(sorted_benign, x):
    """-log10 of the fraction of benign calibration rows that score at least as high as x."""
    n = len(sorted_benign)
    at_least = n - np.searchsorted(sorted_benign, x, side="left")
    return -np.log10((1.0 + at_least) / (n + 1.0))


def one_split(normalized, oriented, group, rng):
    """One calibrate-then-measure round. Returns ({combiner: {metric: value}}, logistic weights)."""
    benign = rng.permutation(np.flatnonzero(group == 0))
    attacks = rng.permutation(np.flatnonzero(group != 0))
    cal_b, ev_b = np.array_split(benign, 2)
    cal_a, ev_a = np.array_split(attacks, 2)

    sorted_cal = {m: np.sort(oriented[m][cal_b]) for m in MODELS}

    def features(idx):
        norm = {m: normalized[m][idx] for m in MODELS}
        surp = {m: surprise(sorted_cal[m], oriented[m][idx]) for m in MODELS}
        return norm, surp

    cal_b_feat, ev_b_feat, ev_a_feat = features(cal_b), features(ev_b), features(ev_a)

    # The logistic regression is the only candidate that LEARNS from attacks, so it
    # trains on the calibration half of benign AND attack rows, never the held-out half.
    train_idx = np.concatenate([cal_b, cal_a])
    _, train_surp = features(train_idx)
    X_train = np.column_stack([train_surp[m] for m in MODELS])
    y_train = np.concatenate([np.zeros(len(cal_b)), np.ones(len(cal_a))])
    logistic = LogisticRegression(max_iter=300, class_weight="balanced").fit(X_train, y_train)

    def logistic_score(feat):
        return logistic.decision_function(np.column_stack([feat[1][m] for m in MODELS]))

    scorers = dict(COMBINERS)
    scorers["logistic (tail inputs)"] = lambda N, S: logistic.decision_function(
        np.column_stack([S[m] for m in MODELS]))

    group_ev_a = group[ev_a]
    results = {}
    for name, fn in scorers.items():
        s_cal_b = fn(*cal_b_feat)
        s_ev_b = fn(*ev_b_feat)
        s_ev_a = fn(*ev_a_feat)
        out = {}
        for label, mask in (("all", np.ones(len(ev_a), bool)),
                            ("w10", group_ev_a == 1), ("w100", group_ev_a == 2)):
            if mask.sum() == 0:
                out[f"auc_{label}"] = np.nan
                continue
            y = np.concatenate([np.zeros(len(s_ev_b)), np.ones(mask.sum())])
            out[f"auc_{label}"] = roc_auc_score(y, np.concatenate([s_ev_b, s_ev_a[mask]]))
        for budget in BUDGETS:
            threshold = np.quantile(s_cal_b, 1.0 - budget)   # set from CALIBRATION benign only
            out[f"fpr_{budget}"] = float(np.mean(s_ev_b > threshold))
            for label, g in (("w10", 1), ("w100", 2)):
                m = group_ev_a == g
                out[f"tpr_{label}_{budget}"] = float(np.mean(s_ev_a[m] > threshold)) if m.any() else np.nan
        results[name] = out
    return results, logistic.coef_[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--scores", type=Path, default=SAVED_MODELS_DIR / "split_raw_scores.npz")
    parser.add_argument("--split", choices=["val", "test"], default="val")
    parser.add_argument("--repeats", type=int, default=5, help="random calibrate/measure splits to average")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()

    if not args.scores.exists():
        sys.exit(f"{args.scores} not found. Create it with:  python ml/export_split_scores.py")

    raw, labels = load_scores(args.scores, args.split)
    group = group_of(labels)
    normalizer = ScoreNormalizer.load(SAVED_MODELS_DIR / "norm_bounds.json")
    normalized = normalizer.transform(raw)
    oriented = anomaly_oriented(raw)

    print(f"Split: {args.split} | benign {int((group == 0).sum()):,} | "
          f"window-10 attack {int((group == 1).sum()):,} | window-100 attack {int((group == 2).sum()):,}")
    print(f"{args.repeats} random calibrate/measure splits (benign and attack rows each cut in half).\n")

    outcomes = [one_split(normalized, oriented, group, np.random.default_rng(args.seed + r))
                for r in range(args.repeats)]
    rounds = [o[0] for o in outcomes]
    logistic_weights = np.mean([o[1] for o in outcomes], axis=0)
    names = list(rounds[0])
    keys = list(rounds[0][names[0]])
    mean = {n: {k: float(np.nanmean([r[n][k] for r in rounds])) for k in keys} for n in names}
    spread = max(float(np.nanstd([r[n][k] for r in rounds])) for n in names for k in keys)

    header = (f"{'combiner':<24}{'AUC all':>8}{'w10':>7}{'w100':>7} |"
              f"{'5%: FPR':>9}{'TPR w10':>9}{'TPR w100':>10} |"
              f"{'1%: FPR':>9}{'TPR w10':>9}{'TPR w100':>10}")
    print(header)
    print("-" * len(header))
    for n in names:
        m = mean[n]
        print(f"{n:<24}{m['auc_all']:>8.3f}{m['auc_w10']:>7.3f}{m['auc_w100']:>7.3f} |"
              f"{m['fpr_0.05']:>9.1%}{m['tpr_w10_0.05']:>9.1%}{m['tpr_w100_0.05']:>10.1%} |"
              f"{m['fpr_0.01']:>9.1%}{m['tpr_w10_0.01']:>9.1%}{m['tpr_w100_0.01']:>10.1%}")

    print(f"\nLargest standard deviation of any number above across the {args.repeats} splits: {spread:.3f}")
    print("Logistic regression weights on the surprise of each model (a weight near 0 or below means "
          "that model adds nothing):")
    print("  " + ",  ".join(f"{m} {w:+.2f}" for m, w in zip(MODELS, logistic_weights)))
    print("""
How to read it:
  AUC            how well the score separates benign from attack rows (0.5 = not at all).
  5% / 1%        the threshold is set so that about 5% (1%) of CALIBRATION benign rows would be flagged.
                 'FPR' is the false-alarm rate it really produces on held-out benign rows; it should
                 be close to the budget. 'TPR' is the share of attack rows flagged.
  w10 / w100     attacks whose rows are 10-packet averages (scans, spoofing, web attacks) against
                 100-packet averages (floods). The w10 columns are the fair test: the same window
                 size on both sides. Expect them to be lower than w100.
  A combiner is better when its TPR is higher at the SAME FPR, mainly on the w10 columns.

Choose from the validation split. Then rerun with --split test and report THAT.""")


if __name__ == "__main__":
    main()
