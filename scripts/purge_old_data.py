"""Delete reports and calibration labels older than the retention period.

  python scripts/purge_old_data.py                 (uses RETENTION_DAYS and DATABASE_PATH from .env / environment)
  python scripts/purge_old_data.py --days 30

Reports are deleted with their redacted text. The audit log keeps only the counts, never content.
To run it every night on Windows, create a Task Scheduler task that runs this command in the project folder.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402
from app.db import CalibrationStore, ReviewStore  # noqa: E402


def purge(db_path: str, days: int) -> dict:
    if days < 1:
        raise SystemExit("--days must be at least 1")
    reports, labels = ReviewStore(db_path), CalibrationStore(db_path)
    try:
        return {
            "reports_deleted": reports.purge_older_than(days, actor="retention-job"),
            "calibration_labels_deleted": labels.purge_labels_older_than(days),
            "older_than_days": days,
        }
    finally:
        reports.close_database()
        labels.close_database()


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--days", type=int, default=settings.retention_days)
    parser.add_argument("--db", default=settings.database_path)
    args = parser.parse_args()
    result = purge(args.db, args.days)
    print(f"Deleted {result['reports_deleted']} reports and {result['calibration_labels_deleted']} "
          f"calibration labels older than {result['older_than_days']} days from {args.db}")


if __name__ == "__main__":
    main()
