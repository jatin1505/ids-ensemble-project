"""
ml/export_split_scores.py

Scores the VALIDATION and TEST splits once with the three frozen models and saves
the RAW scores (no sign flip, no normalization) plus the labels. Everything that
compares ways of combining the models (ml/evaluate_combiners.py) then reads this
one file instead of rerunning the models, so a comparison takes seconds.

Run from the project root, after preprocessing and training have produced
data/processed/X_val.npy, y_val.npy, X_test.npy, y_test.npy and the three models:

    python ml/export_split_scores.py

Output: ml/saved_models/split_raw_scores.npz, with these arrays for each split
        ("val" and "test"):
            <split>_isolation_forest   decision_function()   (lower = more anomalous)
            <split>_autoencoder        reconstruction error  (higher = more anomalous)
            <split>_gmm                score_samples()       (lower = more anomalous)
            <split>_y                  the label of each row, as text

The file is large-ish (a few tens of MB) and git-ignored like everything in
ml/saved_models/. It holds scores and labels only, not the traffic.
"""
import time

import joblib
import numpy as np
from tensorflow import keras

from config import PROCESSED_DIR, SAVED_MODELS_DIR

CHUNK = 100_000        # rows per call into the models, to keep memory modest
MODELS = ["isolation_forest", "autoencoder", "gmm"]


def score_split(X, if_model, ae_model, gmm_model):
    parts = {m: [] for m in MODELS}
    for start in range(0, len(X), CHUNK):
        chunk = X[start:start + CHUNK]
        reconstruction = ae_model.predict(chunk, batch_size=1024, verbose=0)
        parts["isolation_forest"].append(if_model.decision_function(chunk))
        parts["autoencoder"].append(np.mean(np.square(chunk - reconstruction), axis=1))
        parts["gmm"].append(gmm_model.score_samples(chunk))
    return {m: np.concatenate(v) for m, v in parts.items()}


def main():
    print("Loading the models ...")
    if_model = joblib.load(SAVED_MODELS_DIR / "isolation_forest.joblib")
    ae_model = keras.models.load_model(SAVED_MODELS_DIR / "autoencoder.keras")
    gmm_model = joblib.load(SAVED_MODELS_DIR / "gmm.joblib")

    results = {}
    for split in ("val", "test"):
        X = np.load(PROCESSED_DIR / f"X_{split}.npy")
        y = np.load(PROCESSED_DIR / f"y_{split}.npy", allow_pickle=True).astype(str)
        print(f"Scoring the {split} split: {len(X):,} rows ...")
        t0 = time.time()
        scores = score_split(X, if_model, ae_model, gmm_model)
        print(f"  done in {time.time() - t0:.0f} s")
        for m in MODELS:
            results[f"{split}_{m}"] = scores[m]
        results[f"{split}_y"] = y

    out_path = SAVED_MODELS_DIR / "split_raw_scores.npz"
    np.savez_compressed(out_path, **results)
    print(f"\nSaved {out_path}  ({out_path.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
