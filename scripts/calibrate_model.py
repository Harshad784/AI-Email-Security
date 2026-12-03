"""Fit a calibration file for one deployment's mail.

  python scripts/calibrate_model.py --model artifacts/holdout_sa.joblib --source spamassassin --sample 100

Takes labeled emails (columns label, subject, body, source as in merged.csv or feedback.csv), scores them
with the model, and learns the per-class correction. Then point the app at it:

  set CALIBRATION_PATH=artifacts\\calibration.joblib

The labeled sample must be a RANDOM sample of the mail you will really see, including ordinary
legitimate mail. A sample made only of suspicious emails teaches the wrong correction.
Use a model trained WITHOUT this source if you want an honest measurement of the effect.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sklearn.model_selection import train_test_split  # noqa: E402

from app.models.baseline import load_model  # noqa: E402
from app.models.calibration import METHODS, fit_calibrator, save_calibrator  # noqa: E402
from app.models.data import read_labeled_rows  # noqa: E402

MIN_RECOMMENDED = 30


def build_calibrator(model, rows: list[dict], *, method: str = "bias", seed: int = 42, meta=None):
    proba = model.predict_proba([r["text"] for r in rows])
    return fit_calibrator(proba, [r["label"] for r in rows], method=method, seed=seed, meta=meta)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--model", type=Path, default=Path("artifacts/baseline.joblib"))
    parser.add_argument("--data", type=Path, default=Path("data/processed/merged.csv"))
    parser.add_argument("--source", help="only use rows from this source")
    parser.add_argument("--sample", type=int, help="draw this many rows at random (stratified by label)")
    parser.add_argument("--method", choices=list(METHODS), default="bias")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=Path, default=Path("artifacts/calibration.joblib"))
    args = parser.parse_args()

    rows = read_labeled_rows(args.data)
    if args.source:
        rows = [r for r in rows if r["source"] == args.source]
    if not rows:
        raise SystemExit("No labeled rows found. Check --data and --source.")
    if args.sample and args.sample < len(rows):
        _, rows = train_test_split(
            rows, test_size=args.sample, random_state=args.seed, stratify=[r["label"] for r in rows]
        )
    counts = Counter(r["label"] for r in rows)
    print(f"Calibrating on {len(rows)} emails: {dict(counts)}")
    if len(rows) < MIN_RECOMMENDED:
        print(f"Warning: fewer than {MIN_RECOMMENDED} examples. The correction may be unreliable.")
    if args.method == "bias" and len(counts) < 3:
        print("Note: some classes are absent from the sample. Their scores are kept, not erased.")

    model = load_model(args.model)
    calibrator = build_calibrator(
        model, rows, method=args.method, seed=args.seed,
        meta={"source": args.source, "model_version": model.version},
    )
    save_calibrator(calibrator, args.out)
    print(f"Saved {args.out}")
    if calibrator.method == "bias":
        print("Learned bias per class (positive raises a class):", calibrator.meta["bias"])


if __name__ == "__main__":
    main()
