#!/usr/bin/env bash
# Evaluate the frozen IDS ensemble on a PCAP captured by this project's lab.
# Run from anywhere: bash evaluate_lab_ensemble.sh <capture.pcap> <phases.csv> [output.csv]
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# This script is intended to be placed in the repository root. If placed in
# another directory, set PROJECT_ROOT=/path/to/ids-ensemble-project.
PROJECT_ROOT="${PROJECT_ROOT:-$SCRIPT_DIR}"

usage() {
  echo "Usage: bash $0 <capture.pcap> <phases.csv> [output.csv]"
  echo "Example: bash $0 ~/lab-captures/session2_20261129T120000Z.pcap ~/lab-captures/phases_20261129T120000Z.csv"
}

if [[ $# -lt 2 || $# -gt 3 ]]; then usage; exit 2; fi
PCAP="$(realpath -m "$1")"
PHASES="$(realpath -m "$2")"
OUT="${3:-$PROJECT_ROOT/results/lab_ensemble_scores.csv}"
mkdir -p "$(dirname -- "$OUT")"
OUT="$(realpath -m "$OUT")"

[[ -f "$PCAP" ]] || { echo "ERROR: PCAP not found: $PCAP" >&2; exit 1; }
[[ -f "$PHASES" ]] || { echo "ERROR: phase log not found: $PHASES" >&2; exit 1; }
[[ -f "$PROJECT_ROOT/backend/model_runtime.py" ]] || {
  echo "ERROR: project root not found at $PROJECT_ROOT. Put this script in the repository root or set PROJECT_ROOT." >&2
  exit 1
}

if [[ -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
  PYTHON="${PYTHON:-$PROJECT_ROOT/.venv/bin/python}"
else
  PYTHON="${PYTHON:-python3}"
fi

cd "$PROJECT_ROOT"
echo "[1/2] Extracting packet windows and phase labels..."
WINDOWS="${OUT%.csv}.windows.csv"
"$PYTHON" -m live.extract_pcap "$PCAP" "$WINDOWS" --phases "$PHASES"

echo
echo "[2/2] Scoring windows with Isolation Forest, Autoencoder, GMM and ensemble..."
PROJECT_ROOT="$PROJECT_ROOT" "$PYTHON" - "$WINDOWS" "$OUT" <<'PY'
import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

root = Path(os.environ["PROJECT_ROOT"]).resolve()
sys.path.insert(0, str(root))
windows_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])

from backend import model_runtime
from ensemble.risk_engine import fuse, classify

models_dir = root / "ml" / "saved_models"
required = [
    "scaler.joblib", "feature_columns.json", "isolation_forest.joblib",
    "autoencoder.keras", "gmm.joblib", "norm_bounds.json",
]
missing = [name for name in required if not (models_dir / name).is_file()]
if missing:
    raise SystemExit(
        "Missing trained model artifacts in ml/saved_models/: " + ", ".join(missing)
        + "\nRestore the trained artifacts before running this evaluation."
    )

frame = pd.read_csv(windows_path)
if frame.empty:
    raise SystemExit("No complete packet windows were extracted from this PCAP.")
if "phase" not in frame.columns:
    raise SystemExit("Extracted CSV has no 'phase' column. Check the phase log.")

# Only compare the two documented normal phases with the named attack phases.
# Boundary/idle windows marked 'unlabeled' are retained in the output but are
# excluded from AUC calculations.
normal_phases = {"normal_light", "normal_busy"}
attack_phases = [
    "http_flood", "syn_flood", "udp_flood", "icmp_flood", "port_scan"
]
scored_mask = frame["phase"].isin(normal_phases | set(attack_phases))
scored = frame.loc[scored_mask].copy().reset_index(drop=True)
if scored.empty or not (scored["phase"].isin(normal_phases)).any():
    raise SystemExit("No labeled normal windows found. Verify that the phase CSV matches this PCAP.")

with open(models_dir / "feature_columns.json") as f:
    feature_columns = json.load(f)
missing_features = [c for c in feature_columns if c not in scored.columns]
if missing_features:
    raise SystemExit(f"PCAP extractor is missing model features: {missing_features[:8]}")

model_runtime.load_runtime()
features = scored[feature_columns].copy()
features = model_runtime.fill_neutralized(features)

# Any remaining NaN/Inf means the feature extraction/fill stage is incomplete.
values = features.to_numpy(dtype="float64")
if not np.isfinite(values).all():
    bad_cols = features.columns[~np.isfinite(values).all(axis=0)].tolist()
    raise SystemExit(f"Non-finite feature values remain after neutralization: {bad_cols[:8]}")

scores = model_runtime.normalized_scores(features)
model_names = ["isolation_forest", "autoencoder", "gmm"]
for name in model_names:
    scored[f"{name}_score"] = scores[name]

fused = np.array([
    fuse({name: float(scores[name][i]) for name in model_names})
    for i in range(len(scored))
], dtype=float)
scored["ensemble_score"] = fused
scored["risk_level"] = [classify(float(s)) for s in fused]

# Save every labeled scored window with the individual and fused scores.
scored.to_csv(out_path, index=False)

print(f"\nScored windows: {len(scored):,}")
print(f"Saved per-window scores: {out_path}")
print("\nRisk-level distribution by phase (current project thresholds):")
print(f"{'Phase':<16}{'Windows':>11}{'Low':>9}{'Medium':>10}{'High':>9}{'Mean fused':>13}")
for phase in ["normal_light", "normal_busy"] + attack_phases:
    group = scored.loc[scored.phase == phase]
    if group.empty:
        continue
    counts = group["risk_level"].value_counts()
    n = len(group)
    print(
        f"{phase:<16}{n:>11,}"
        f"{100*counts.get('Low', 0)/n:>8.1f}%"
        f"{100*counts.get('Medium', 0)/n:>9.1f}%"
        f"{100*counts.get('High', 0)/n:>8.1f}%"
        f"{group['ensemble_score'].mean():>13.4f}"
    )

print("\nROC-AUC: each attack phase vs combined normal_light + normal_busy")
print(f"{'Attack phase':<16}{'IF':>10}{'Autoencoder':>14}{'GMM':>10}{'Ensemble':>12}")
normal_mask = scored.phase.isin(normal_phases).to_numpy()
for phase in attack_phases:
    attack_mask = (scored.phase == phase).to_numpy()
    if not attack_mask.any():
        print(f"{phase:<16}{'not present':>46}")
        continue
    keep = normal_mask | attack_mask
    y = attack_mask[keep].astype(int)
    if len(np.unique(y)) < 2:
        print(f"{phase:<16}{'insufficient classes':>46}")
        continue
    vals = [roc_auc_score(y, scores[name][keep]) for name in model_names]
    auc_fused = roc_auc_score(y, fused[keep])
    print(f"{phase:<16}{vals[0]:>10.4f}{vals[1]:>14.4f}{vals[2]:>10.4f}{auc_fused:>12.4f}")

print("\nNotes:")
print("- ROC-AUC measures ranking/discrimination, not classification accuracy.")
print("- Risk percentages use the repository's current Low/Medium/High thresholds.")
print("- Unlabeled phase-boundary/idle windows are excluded from scoring metrics.")
print("- This is offline PCAP evaluation, not live dashboard integration.")
PY

echo
echo "Done. Open the CSV to inspect every window's three model scores and fused score."
