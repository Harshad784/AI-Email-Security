"""Read labeled CSV files produced by scripts/build_dataset.py."""
from __future__ import annotations

import csv
from pathlib import Path

from app.models.baseline import LABELS, make_text

csv.field_size_limit(10_000_000)


def read_labeled_csv(path: str | Path) -> tuple[list[str], list[str], int]:
    """Return (texts, labels, skipped_rows). Rows with an unknown label are skipped."""
    texts: list[str] = []
    labels: list[str] = []
    skipped = 0
    with Path(path).open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            label = (row.get("label") or "").strip().lower()
            if label not in LABELS:
                skipped += 1
                continue
            texts.append(make_text(row.get("subject", ""), row.get("body", "")))
            labels.append(label)
    return texts, labels, skipped


def read_labeled_rows(path: str | Path) -> list[dict]:
    """Rows with text, label, and source, for experiments that split by source."""
    rows: list[dict] = []
    with Path(path).open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            label = (row.get("label") or "").strip().lower()
            if label in LABELS:
                rows.append(
                    {
                        "text": make_text(row.get("subject", ""), row.get("body", "")),
                        "label": label,
                        "source": (row.get("source") or "").strip(),
                    }
                )
    return rows
