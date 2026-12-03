"""Measure the whole product (text model + sender, link and language rules) on raw .eml files.

  python scripts/evaluate_pipeline.py --eml-dir data/raw/phishing_pot

For a folder that holds only phishing, the outcomes mean:
  phishing_confident  the app says "Likely phishing"           (caught)
  needs_review        the app is unsure and sends it to review (caught by a human)
  spam                the app says "looks like spam"           (a miss: the user is told no phishing)
  legitimate          the app says "no strong signs"           (the dangerous miss)

It also shows how many spam and legitimate verdicts have a non-trivial phishing probability, to
help choose a threshold for sending them to review. Files are only read, never sent anywhere.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.parsing import ParseError, parse_eml_bytes  # noqa: E402
from app.pipeline import analyze_message  # noqa: E402
from app.privacy import csv_safe  # noqa: E402

THRESHOLDS = (0.05, 0.1, 0.2, 0.3, 0.5)
EMPTY_BODY_CHARS = 20


def analyze_file(path: Path) -> dict | None:
    """Run the real pipeline on one file. Returns None if it cannot be read or analyzed."""
    try:
        message = parse_eml_bytes(path.read_bytes())
        result = analyze_message(message)
    except (ParseError, OSError):
        return None
    except Exception:
        return None
    flags = {f"sender:{f}" for f in result["sender"]["flags"]}
    flags |= {f"link:{f}" for link in result["links"] for f in link["flags"]}
    flags |= {f"language:{f}" for f in result["language"]["flags"]}
    address = message.from_raw.rsplit("@", 1)[-1].strip("> ").lower() if "@" in message.from_raw else ""
    return {
        "reasons": list(result.get("review_reasons") or []),
        "file": path.name,
        "subject": message.subject[:80],
        "sender_domain": address,
        "label": result["label"],
        "uncertain": bool(result["uncertain"]),
        "model_only": bool(result.get("model_only")),
        "p_legitimate": result["probabilities"]["legitimate"],
        "p_phishing": result["probabilities"]["phishing"],
        "p_spam": result["probabilities"]["spam"],
        "score": result["score"],
        "flags": sorted(flags),
        "body_chars": len(message.body_text),
    }


def outcome(record: dict) -> str:
    if record["uncertain"]:
        return "needs_review"
    return {"phishing": "phishing_confident", "spam": "spam"}.get(record["label"], "legitimate")


def summarize(records: list[dict], unreadable: int = 0, expect: str = "phishing") -> dict:
    n = len(records)
    outcomes = Counter(outcome(r) for r in records)

    def share(count: int) -> float:
        return round(count / n, 4) if n else 0.0

    flags = Counter(flag for r in records for flag in r["flags"])
    empty = [r for r in records if r["body_chars"] < EMPTY_BODY_CHARS]
    review_reasons = Counter(reason for r in records for reason in r.get("reasons", []))
    legit_view = {
        # For a folder of legitimate mail: anything but "legitimate" is a false alarm.
        "confident_false_alarms": share(outcomes["phishing_confident"] + outcomes["spam"]),
        "extra_review_load": share(outcomes["needs_review"]),
        "correctly_legitimate": share(outcomes["legitimate"]),
    }
    return {
        "expected_content": expect,
        "false_alarm_view_for_legitimate_mail": legit_view if expect == "legitimate" else None,
        "review_reasons": dict(review_reasons.most_common()),
        "n": n,
        "unreadable_files": unreadable,
        "outcomes": {k: {"count": outcomes[k], "share": share(outcomes[k])}
                     for k in ("phishing_confident", "needs_review", "spam", "legitimate")},
        "caught_or_sent_to_review": share(outcomes["phishing_confident"] + outcomes["needs_review"]),
        "dangerous_misses_called_legitimate": share(outcomes["legitimate"]),
        "spam_verdicts_that_would_go_to_review_at_phishing_probability": {
            str(t): sum(1 for r in records if outcome(r) == "spam" and r["p_phishing"] >= t)
            for t in THRESHOLDS
        },
        "legitimate_verdicts_that_would_go_to_review_at_phishing_probability": {
            str(t): sum(1 for r in records if outcome(r) == "legitimate" and r["p_phishing"] >= t)
            for t in THRESHOLDS
        },
        "rules_alone_corroborate_phishing": sum(1 for r in records if r["score"] >= 3),
        "near_empty_bodies": len(empty),
        "outcomes_for_near_empty_bodies": dict(Counter(outcome(r) for r in empty)),
        "most_common_rule_flags": flags.most_common(12),
    }


def print_report(report: dict) -> None:
    n = report["n"]
    print(f"\nAnalyzed {n} emails ({report['unreadable_files']} unreadable files skipped)\n")
    for key, row in report["outcomes"].items():
        print(f"  {key:<20}{row['count']:>7}  {row['share']:>7.1%}")
    if report["expected_content"] == "legitimate":
        view = report["false_alarm_view_for_legitimate_mail"]
        print("\n  This folder is LEGITIMATE mail, so lower is better for the first two lines:")
        print(f"  confident false alarms (phishing or spam verdict): {view['confident_false_alarms']:.1%}")
        print(f"  extra review load (needs review): {view['extra_review_load']:.1%}")
        print(f"  correctly legitimate: {view['correctly_legitimate']:.1%}")
    else:
        print(f"\n  caught or sent to review: {report['caught_or_sent_to_review']:.1%}")
        print(f"  dangerous misses (called legitimate): {report['dangerous_misses_called_legitimate']:.1%}")
    print("  why emails were sent to review:", report["review_reasons"])
    print("\n  Spam verdicts that would go to review if phishing probability is at least:")
    for t, count in report["spam_verdicts_that_would_go_to_review_at_phishing_probability"].items():
        print(f"    {t:>5}: {count}")
    print("\n  Legitimate verdicts that would go to review if phishing probability is at least:")
    for t, count in report["legitimate_verdicts_that_would_go_to_review_at_phishing_probability"].items():
        print(f"    {t:>5}: {count}")
    print(f"\n  rules alone corroborate phishing (score >= 3): {report['rules_alone_corroborate_phishing']}")
    print(f"  near-empty bodies: {report['near_empty_bodies']}  {report['outcomes_for_near_empty_bodies']}")
    print("  most common rule flags:", report["most_common_rule_flags"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--eml-dir", type=Path, required=True)
    parser.add_argument("--model", type=Path, help="model file (default: the app's MODEL_PATH setting)")
    parser.add_argument(
        "--save-scores", type=Path,
        help="write each email's scores (numbers only, no content) for scripts/threshold_sweep.py",
    )
    parser.add_argument("--calibration", type=Path, help="calibration file from scripts/calibrate_model.py")
    parser.add_argument("--limit", type=int, help="only analyze the first N files (quick trial)")
    parser.add_argument(
        "--expect", choices=["phishing", "legitimate", "spam"], default="phishing",
        help="what the folder holds. 'legitimate' reports false alarms instead of misses",
    )
    parser.add_argument(
        "--all-files", action="store_true",
        help="read every file, not only *.eml (SpamAssassin files have no extension)",
    )
    parser.add_argument("--out", type=Path, default=Path("artifacts/pipeline_eval.json"))
    parser.add_argument("--missed-out", type=Path, default=Path("artifacts/pipeline_missed.csv"))
    args = parser.parse_args()
    if args.model:
        os.environ["MODEL_PATH"] = str(args.model)
    if args.calibration:
        os.environ["CALIBRATION_PATH"] = str(args.calibration)

    if args.all_files:
        files = sorted(p for p in args.eml_dir.rglob("*") if p.is_file() and p.name != "cmds")
    else:
        files = sorted(args.eml_dir.rglob("*.eml"))
    if args.limit:
        files = files[: args.limit]
    if not files:
        raise SystemExit(f"No .eml files found under {args.eml_dir}")

    records, unreadable = [], 0
    for index, path in enumerate(files, 1):
        record = analyze_file(path)
        if record is None:
            unreadable += 1
        else:
            records.append(record)
        if index % 1000 == 0:
            print(f"  ...{index}/{len(files)}", flush=True)

    report = summarize(records, unreadable, args.expect)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2))

    bad_outcomes = {
        "phishing": ("legitimate",),
        "spam": ("legitimate",),
        "legitimate": ("phishing_confident", "spam"),
    }[args.expect]
    missed = [r for r in records if outcome(r) in bad_outcomes][:500]

    with args.missed_out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["file", "subject", "sender_domain", "p_phishing", "p_spam", "body_chars"])
        for r in missed:
            writer.writerow([csv_safe(r[k]) for k in
                             ("file", "subject", "sender_domain", "p_phishing", "p_spam", "body_chars")])

    print_report(report)
    kind = "dangerous misses" if args.expect == "phishing" else "confident false alarms"
    print(f"\nReport written to {args.out}\nFirst {len(missed)} {kind} listed in {args.missed_out}")


if __name__ == "__main__":
    main()
