"""Train the TF-IDF + logistic regression baseline with a fixed seed.

  python scripts/train_baseline.py --data data/processed/merged.csv
  python scripts/train_baseline.py --data data/processed/merged.csv --feedback data/feedback.csv

--holdout-source NAME trains on every source EXCEPT NAME and validates on NAME alone. This is the honest
test of whether the model works on mail from a source it has never seen (a random split of one merged
file hides that).

--feedback adds reviewer-corrected examples (export them from /export/feedback.csv) to the
TRAINING split only, each counted --feedback-weight times, so a few corrections can outweigh
a bias learned from thousands of old emails. They are not part of the validation split.

Outputs (git-ignored):
  artifacts/baseline.joblib             the trained model (trained on the training split only)
  artifacts/metrics_validation.json     metrics on the held-out validation split

The same data and seed give identical results. The data file's SHA-256 is stored with the model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sklearn.model_selection import train_test_split  # noqa: E402

from app.models.baseline import BASELINE_VERSION, LABELS, save_model, train_model  # noqa: E402
from app.models.data import read_labeled_csv, read_labeled_rows  # noqa: E402
from app.models.evaluation import evaluate  # noqa: E402


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def model_version_for(meta: dict) -> str:
    """A version that changes whenever the training data or settings change, and stays the same when
    they do not. A calibration is tied to this id, so retraining on different data marks it out of date,
    while repeating the same training (same data, same seed) leaves it valid."""
    keys = ("data_sha256", "feedback_sha256", "feedback_weight", "seed", "test_size", "min_df", "holdout_source")
    digest = hashlib.sha256(json.dumps({k: meta.get(k) for k in keys}, sort_keys=True).encode()).hexdigest()
    return f"{BASELINE_VERSION}-{digest[:8]}"


def run_training(
    data: Path,
    out: Path,
    metrics_out: Path,
    *,
    seed: int = 42,
    test_size: float = 0.2,
    min_df: int = 3,
    feedback: Path | None = None,
    feedback_weight: float = 5.0,
    holdout_source: str | None = None,
) -> dict:
    if holdout_source:
        rows = read_labeled_rows(data)
        x_train = [r["text"] for r in rows if r["source"] != holdout_source]
        y_train = [r["label"] for r in rows if r["source"] != holdout_source]
        x_val = [r["text"] for r in rows if r["source"] == holdout_source]
        y_val = [r["label"] for r in rows if r["source"] == holdout_source]
        skipped = 0
        counts = Counter(r["label"] for r in rows)
        if not x_val:
            raise SystemExit(f"No rows with source '{holdout_source}' in {data}")
        if len(set(y_train)) < 2:
            raise SystemExit("Training needs at least two classes after removing the held-out source")
    else:
        texts, labels, skipped = read_labeled_csv(data)
        if not texts:
            raise SystemExit(f"No usable rows in {data}")
        counts = Counter(labels)
        if len(counts) < 2:
            raise SystemExit(f"Need at least two classes, found only: {dict(counts)}")
        x_train, x_val, y_train, y_val = train_test_split(
            texts, labels, test_size=test_size, random_state=seed, stratify=labels
        )
    weights = [1.0] * len(x_train)
    n_feedback = 0
    if feedback is not None:
        fb_texts, fb_labels, _ = read_labeled_csv(feedback)
        x_train = list(x_train) + fb_texts
        y_train = list(y_train) + fb_labels
        weights += [feedback_weight] * len(fb_texts)
        n_feedback = len(fb_texts)

    meta = {
        "data_file": str(data),
        "data_sha256": file_sha256(data),
        "n_train": len(x_train),
        "n_validation": len(x_val),
        "class_counts": dict(counts),
        "skipped_rows": skipped,
        "seed": seed,
        "test_size": test_size,
        "min_df": min_df,
        "holdout_source": holdout_source,
        "validation_class_counts": dict(Counter(y_val)),
        "n_feedback": n_feedback,
        "feedback_weight": feedback_weight if n_feedback else None,
        "feedback_sha256": file_sha256(feedback) if feedback is not None else None,
    }
    model = train_model(
        x_train, y_train, seed=seed, min_df=min_df, meta=meta,
        sample_weight=weights if n_feedback else None,
        version=model_version_for(meta),
    )
    save_model(model, out)

    proba = model.predict_proba(x_val)

    y_pred = [LABELS[i] for i in proba.argmax(axis=1)]
    metrics = {"model_version": model.version, "meta": meta, **evaluate(y_val, y_pred, proba)}
    metrics_out.parent.mkdir(parents=True, exist_ok=True)
    metrics_out.write_text(json.dumps(metrics, indent=2))
    return metrics


def print_report(metrics: dict) -> None:
    print(f"n={metrics['n']}  accuracy={metrics['accuracy']}  macro_f1={metrics['macro_f1']}")
    print(f"false positive rate on legitimate mail: {metrics['false_positive_rate_on_legitimate']}")
    print(f"{'class':<12}{'precision':>10}{'recall':>10}{'f1':>8}{'support':>9}")
    for label, row in metrics["per_class"].items():
        print(
            f"{label:<12}{row['precision']:>10}{row['recall']:>10}{row['f1']:>8}{row['support']:>9}"
        )
    print("PR-AUC:", metrics["pr_auc"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path("data/processed/merged.csv"))
    parser.add_argument("--out", type=Path, default=Path("artifacts/baseline.joblib"))
    parser.add_argument("--metrics-out", type=Path, default=Path("artifacts/metrics_validation.json"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--min-df", type=int, default=3)
    parser.add_argument("--feedback", type=Path, help="CSV of reviewer-corrected examples")
    parser.add_argument("--holdout-source", help="validate only on this source, train on the rest")
    parser.add_argument("--feedback-weight", type=float, default=5.0)
    args = parser.parse_args()

    metrics = run_training(
        args.data, args.out, args.metrics_out,
        seed=args.seed, test_size=args.test_size, min_df=args.min_df,
        feedback=args.feedback, feedback_weight=args.feedback_weight,
        holdout_source=args.holdout_source,
    )
    print(f"Model saved to {args.out}")
    if args.feedback:
        print(f"Included {metrics['meta']['n_feedback']} reviewer-corrected examples")
    print_report(metrics)


if __name__ == "__main__":
    main()
