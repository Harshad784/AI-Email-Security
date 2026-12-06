import sqlite3
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from purge_old_data import purge  # noqa: E402

from app.db import CalibrationStore, ReviewStore  # noqa: E402
from app.pipeline import analyze_message  # noqa: E402
from app.reports import build_report  # noqa: E402
from tests.helpers import load  # noqa: E402

OLD, NEW = "2020-01-01T00:00:00Z", "2999-01-01T00:00:00Z"


@contextmanager
def closing(store):
    """Always release the database file, as Windows cannot delete a file that is still open."""
    try:
        yield store
    finally:
        store.close_database()

SCORES = {"legitimate": 0.8, "phishing": 0.1, "spam": 0.1}


def _report(user):
    message = load("ham_meeting.eml")
    return build_report(message, analyze_message(message), user, secret="s")


def test_purge_removes_only_old_reports_and_labels_and_keeps_the_audit_trail():
    with tempfile.TemporaryDirectory() as tmp:
        db = str(Path(tmp) / "app.sqlite")
        with closing(ReviewStore(db, clock=lambda: OLD)) as store:
            store.create_report(_report("old@example.com"))
        with closing(ReviewStore(db, clock=lambda: NEW)) as store:
            store.create_report(_report("new@example.com"))
        with closing(CalibrationStore(db, clock=lambda: OLD)) as store:
            store.add_label("u", "old-ref", "spam", SCORES, "v1")
        with closing(CalibrationStore(db, clock=lambda: NEW)) as store:
            store.add_label("u", "new-ref", "spam", SCORES, "v1")

        result = purge(db, 30)
        assert result == {"reports_deleted": 1, "calibration_labels_deleted": 1, "older_than_days": 30}

        with closing(ReviewStore(db)) as reports, closing(CalibrationStore(db)) as labels:
            assert len(reports.list_reports()) == 1
            assert labels.labeled_refs("u") == {"new-ref"}
            actions = [row["action"] for row in reports.audit_rows()]
            assert actions.count("report_created") == 2 and "purged" in actions  # counts only, no content
        assert purge(db, 30)["reports_deleted"] == 0  # running it again is harmless


def test_stores_release_the_database_file_when_closed():
    # Windows cannot delete a database file while a connection is open, so close() must really close it.
    for make in (ReviewStore, CalibrationStore):
        store = make()
        store.close_database()
        try:
            store._conn.execute("SELECT 1")
        except sqlite3.ProgrammingError:
            continue
        raise AssertionError(f"{make.__name__}.close_database() did not close the connection")


def test_purge_rejects_a_zero_or_negative_period():
    for days in (0, -5):
        try:
            purge(":memory:", days)
        except SystemExit:
            continue
        raise AssertionError("expected SystemExit")
