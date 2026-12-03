"""CSV exports. Every cell is neutralized against spreadsheet formula injection."""
from __future__ import annotations

import csv
import io

from app.privacy import csv_safe

INCIDENT_COLUMNS = [
    "id", "created_at", "status", "model_label", "final_label", "uncertain", "model_only",
    "model_version", "sender_domain", "subject", "reviewer",
]
FEEDBACK_COLUMNS = ["source", "label", "sender", "subject", "body", "content_hash"]


def to_csv(rows: list[dict], columns: list[str]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([csv_safe(row.get(column)) for column in columns])
    return buffer.getvalue()
