"""Compare review thresholds on BOTH sides at once: phishing that gets through vs legitimate mail that
gets flagged. Works offline on scores saved by evaluate_pipeline.py (numbers only, no email content).

  python scripts/evaluate_pipeline.py --eml-dir data/raw/phishing_pot --model M --calibration C --save-scores artifacts/scores_phishing.json
  python scripts/evaluate_pipeline.py --eml-dir data/raw/spamassassin/easy_ham --all-files --expect legitimate --model M --calibration C --save-scores artifacts/scores_ham.json
  python scripts/threshold_sweep.py --phishing artifacts/scores_phishing.json --legitimate artifacts/scores_ham.json

Thresholds picked on the same data you measure are optimistic. Confirm the chosen row on a set the
sweep never saw (for example newer phishing and your own inbox).
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.models.classifier import review_decision  # noqa: E402

LEGIT_GRID = (0.02, 0.05, 0.1, 0.2, 0.3)
SPAM_GRID = (0.05, 0.1, 0.2)
RULE_GRID = (3, 4, 5)


def _outcome(decision: dict) -> str:
    if decision["uncertain"]:
        return "review"
    return {"phishing": "phishing", "spam": "spam"}.get(decision["label"], "legitimate")


def outcomes(records: list[dict], thresholds: tuple[float, float, float]) -> dict[str, float]:
    counts: Counter = Counter()
    for r in records:
        probs = {"legitimate": r["p_legitimate"], "phishing": r["p_phishing"], "spam": r["p_spam"]}
        counts[_outcome(review_decision(probs, r["score"], thresholds))] += 1
    n = len(records) or 1
    return {k: counts[k] / n for k in ("phishing", "review", "spam", "legitimate")}


def sweep(phishing: list[dict], legitimate: list[dict]) -> list[dict]:
    rows = []
    for legit_t, spam_t, rule_t in itertools.product(LEGIT_GRID, SPAM_GRID, RULE_GRID):
        thresholds = (float(rule_t), spam_t, legit_t)
        p, h = outcomes(phishing, thresholds), outcomes(legitimate, thresholds)
        rows.append(
            {
                "legit_threshold": legit_t, "spam_threshold": spam_t, "rule_threshold": rule_t,
                "phishing_confident": p["phishing"], "phishing_review": p["review"],
                "phishing_called_spam": p["spam"], "phishing_missed": p["legitimate"],
                "legit_correct": h["legitimate"], "legit_review": h["review"],
                "legit_confident_false_alarm": h["phishing"] + h["spam"],
            }
        )
    return rows


def best_rows(rows: list[dict], max_legit_review: float, max_false_alarm: float) -> list[dict]:
    ok = [r for r in rows
          if r["legit_review"] <= max_legit_review and r["legit_confident_false_alarm"] <= max_false_alarm]
    return sorted(ok, key=lambda r: (r["phishing_missed"], r["phishing_called_spam"], r["legit_review"]))


def print_rows(rows: list[dict], limit: int = 15) -> None:
    header = (f"{'legit_t':>8}{'spam_t':>7}{'rule_t':>7} | {'phish conf':>10}{'review':>8}{'spam':>7}"
              f"{'MISSED':>8} | {'ham ok':>7}{'review':>8}{'false':>7}")
    print(header)
    for r in rows[:limit]:
        print(f"{r['legit_threshold']:>8}{r['spam_threshold']:>7}{r['rule_threshold']:>7} | "
              f"{r['phishing_confident']:>10.1%}{r['phishing_review']:>8.1%}{r['phishing_called_spam']:>7.1%}"
              f"{r['phishing_missed']:>8.1%} | {r['legit_correct']:>7.1%}{r['legit_review']:>8.1%}"
              f"{r['legit_confident_false_alarm']:>7.1%}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--phishing", type=Path, required=True, help="scores saved from a phishing-only folder")
    parser.add_argument("--legitimate", type=Path, required=True, help="scores saved from a legitimate-only folder")
    parser.add_argument("--max-legit-review", type=float, default=0.25)
    parser.add_argument("--max-false-alarm", type=float, default=0.02)
    parser.add_argument("--out", type=Path, default=Path("artifacts/threshold_sweep.json"))
    args = parser.parse_args()

    phishing = json.loads(args.phishing.read_text())
    legitimate = json.loads(args.legitimate.read_text())
    rows = sweep(phishing, legitimate)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(rows, indent=2))

    print(f"Phishing emails: {len(phishing)}   Legitimate emails: {len(legitimate)}")
    print("MISSED = phishing called legitimate (dangerous). 'false' = legitimate mail called phishing or spam.\n")
    good = best_rows(rows, args.max_legit_review, args.max_false_alarm)
    if good:
        print(f"Best settings with legitimate review load <= {args.max_legit_review:.0%} and "
              f"confident false alarms <= {args.max_false_alarm:.0%}, fewest missed phishing first:\n")
        print_rows(good)
    else:
        print("No setting meets the limits. The closest ones, by fewest missed phishing:\n")
        print_rows(sorted(rows, key=lambda r: (r["phishing_missed"], r["legit_review"])))
    print(f"\nAll {len(rows)} combinations written to {args.out}")


if __name__ == "__main__":
    main()
