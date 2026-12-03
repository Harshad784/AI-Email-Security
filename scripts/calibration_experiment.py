"""How many labeled examples from a NEW source does it take to fix a model that fails on it?

A model trained on other sources often ranks a new source's emails correctly but puts every score in
the wrong place (for example it calls most of the new source's legitimate mail "spam"). This script
fits a tiny recalibration layer (3 inputs -> 3 outputs) on a few labeled examples from the new source
and measures the effect on the rest of that source.

  python scripts/calibration_experiment.py --model artifacts/holdout_sa.joblib --source spamassassin

Use a model that was trained WITHOUT the source (see --holdout-source in train_baseline.py).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sklearn.model_selection import train_test_split  # noqa: E402

from app.models.baseline import LABELS, load_model  # noqa: E402
from app.models.calibration import fit_calibrator  # noqa: E402
from app.models.data import read_labeled_rows  # noqa: E402
from app.models.evaluation import evaluate  # noqa: E402

DEFAULT_SIZES = (30, 100, 300, 1000)


def run_experiment(
    model, texts: list[str], labels: list[str], *, sizes=DEFAULT_SIZES, pool_fraction=0.3, seed=42,
    method: str = "bias",
) -> dict:
    """Return metrics before recalibration and after fitting on each number of examples."""
    proba = model.predict_proba(texts)
    labels_arr = np.array(labels)
    idx = np.arange(len(labels))
    pool_idx, test_idx = train_test_split(
        idx, train_size=pool_fraction, random_state=seed, stratify=labels_arr
    )
    test_labels = labels_arr[test_idx].tolist()

    def summarize(predicted: list[str], scores: np.ndarray) -> dict:
        report = evaluate(test_labels, predicted, scores)
        spam = report["per_class"]["spam"]["recall"]
        return {
            "false_positive_rate": report["false_positive_rate_on_legitimate"],
            "spam_recall": spam,
            "accuracy": report["accuracy"],
            "macro_f1": report["macro_f1"],
        }

    results = [
        {
            "calibration_examples": 0,
            **summarize([LABELS[i] for i in proba[test_idx].argmax(axis=1)], proba[test_idx]),
        }
    ]
    for size in sizes:
        if size >= len(pool_idx):
            continue
        sub_idx, _ = train_test_split(
            pool_idx, train_size=size, random_state=seed, stratify=labels_arr[pool_idx]
        )
        sub_labels = labels_arr[sub_idx]
        if len(set(sub_labels)) < 2:
            continue
        calibrator = fit_calibrator(proba[sub_idx], sub_labels.tolist(), method=method, seed=seed)
        scores = calibrator.apply(proba[test_idx])
        predicted = [LABELS[i] for i in scores.argmax(axis=1)]
        results.append({"calibration_examples": int(size), **summarize(predicted, scores)})
    return {"method": method, "test_examples": len(test_idx), "results": results}


def print_table(report: dict) -> None:
    print(f"\nMethod: {report['method']}. Evaluated on {report['test_examples']} emails the calibration never saw\n")
    print(f"{'calibration examples':>21}{'false pos. rate':>17}{'spam recall':>13}{'accuracy':>10}")
    for row in report["results"]:
        fpr = row["false_positive_rate"]
        label = "none (as trained)" if row["calibration_examples"] == 0 else row["calibration_examples"]
        print(f"{label!s:>21}{fpr if fpr is not None else '-':>17}{row['spam_recall']:>13}{row['accuracy']:>10}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--data", type=Path, default=Path("data/processed/merged.csv"))
    parser.add_argument("--source", required=True, help="the source the model was NOT trained on")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--method", choices=["bias", "full"], default="bias")
    parser.add_argument("--out", type=Path, help="where to write the JSON report")
    args = parser.parse_args()

    rows = [r for r in read_labeled_rows(args.data) if r["source"] == args.source]
    if not rows:
        raise SystemExit(f"No rows with source '{args.source}' in {args.data}")
    model = load_model(args.model)
    report = run_experiment(
        model, [r["text"] for r in rows], [r["label"] for r in rows], seed=args.seed, method=args.method
    )
    out = args.out or Path("artifacts") / f"calibration_{args.source}_{args.method}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2))
    print_table(report)
    print(f"\nReport written to {out}")


if __name__ == "__main__":
    main()
