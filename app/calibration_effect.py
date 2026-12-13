"""Summarize how a user's calibration changes the verdicts on their latest emails."""
from __future__ import annotations

from collections import Counter

OUTCOMES = ("phishing", "review", "spam", "legitimate")


def verdict_key(analysis: dict) -> str:
    """The same four outcomes the inbox badges show. Uncertain results never show the raw label."""
    if analysis.get("uncertain"):
        return "review"
    return {"phishing": "phishing", "spam": "spam"}.get(analysis.get("label"), "legitimate")


def summarize_effect(rows: list[dict], max_changed: int = 15) -> dict:
    """rows: [{"id", "subject", "from", "before": <analysis>, "after": <analysis>}]"""
    before, after = Counter(), Counter()
    changed = []
    for row in rows:
        b, a = verdict_key(row["before"]), verdict_key(row["after"])
        before[b] += 1
        after[a] += 1
        if b != a:
            changed.append({"id": row["id"], "subject": row["subject"], "from": row["from"], "before": b, "after": a})
    return {
        "emails": len(rows),
        "before": {key: before[key] for key in OUTCOMES},
        "after": {key: after[key] for key in OUTCOMES},
        "changed_count": len(changed),
        "changed": changed[:max_changed],
    }
