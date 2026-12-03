"""Evaluate a saved model on a labeled CSV (for example the Phishing Pot test set).

  python scripts/evaluate.py --data data/processed/test_phishing_pot.csv

If the file holds only one class (Phishing Pot is all phishing), only recall for that class
is meaningful. False positives need legitimate emails in the file.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.models.baseline import LABELS, load_model  # noqa: E402
from app.models.data import read_labeled_csv  # noqa: E402
from app.models.evaluation import evaluate  # noqa: E402


def evaluate_csv(model_path: Path, data: Path) -> dict:
    model = load_model(model_path)
    texts, labels, skipped = read_labeled_csv(data)
    if not texts:
        raise SystemExit(f"No usable rows in {data}")
    proba = model.predict_proba(texts)
    y_pred = [LABELS[i] for i in proba.argmax(axis=1)]
    report = evaluate(labels, y_pred, proba)
    report.update({"model_version": model.version, "data_file": str(data), "skipped_rows": skipped})
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--model", type=Path, default=Path("artifacts/baseline.joblib"))
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="where to write the JSON report")
    args = parser.parse_args()

    report = evaluate_csv(args.model, args.data)
    out = args.out or Path("artifacts") / f"metrics_{args.data.stem}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2))

    print(f"Model {report['model_version']} on {args.data}  (n={report['n']})")
    present = [(k, v) for k, v in report["per_class"].items() if v["support"] > 0]
    for label, row in present:
        print(f"  {label}: recall={row['recall']}  precision={row['precision']}  n={row['support']}")
    if len(present) == 1:
        print("Only one class in this file, so only recall is meaningful (no false-positive check).")
    else:
        print(f"  false positive rate on legitimate: {report['false_positive_rate_on_legitimate']}")
    print(f"Full report written to {out}")


if __name__ == "__main__":
    main()
