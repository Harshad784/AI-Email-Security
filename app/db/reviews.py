"""SQLite store for reported emails, reviewer decisions, and the audit log.

Status flow: new -> in_review -> confirmed | corrected -> closed.
The audit log is append-only: database triggers reject any UPDATE or DELETE on it.
Plain sqlite3 keeps v1 light. The schema is simple enough to move to PostgreSQL later.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.models.baseline import LABELS

OPEN_STATUSES = ("new", "in_review")
ALL_STATUSES = ("new", "in_review", "confirmed", "corrected", "closed")
MAX_NOTE_CHARS = 500


class ReviewError(Exception):
    pass


class NotFound(ReviewError):
    pass


class InvalidTransition(ReviewError):
    pass


class ReviewValidationError(ReviewError):
    pass


SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    reporter_ref  TEXT NOT NULL,
    message_ref   TEXT NOT NULL,
    status        TEXT NOT NULL,
    model_label   TEXT NOT NULL,
    uncertain     INTEGER NOT NULL,
    model_only    INTEGER NOT NULL,
    model_version TEXT NOT NULL,
    final_label   TEXT,
    reviewer      TEXT,
    review_note   TEXT,
    reviewed_at   TEXT,
    closed_at     TEXT,
    record_json   TEXT NOT NULL,
    train_subject TEXT NOT NULL DEFAULT '',
    train_body    TEXT NOT NULL DEFAULT '',
    UNIQUE (reporter_ref, message_ref)
);
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports (status, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    report_id   TEXT,
    before_json TEXT,
    after_json  TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReviewStore:
    def __init__(self, path: str = ":memory:", clock: Callable[[], str] = _now):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript(SCHEMA)

    def close_database(self) -> None:
        """Release the database file. Needed on Windows, which will not delete a file that is still open."""
        with self._lock:
            self._conn.close()

    # ---------- helpers ----------
    def _audit(self, actor: str, action: str, report_id: str | None, before=None, after=None) -> None:
        self._conn.execute(
            "INSERT INTO audit_log (ts, actor, action, report_id, before_json, after_json)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (
                self._clock(), actor, action, report_id,
                json.dumps(before) if before is not None else None,
                json.dumps(after) if after is not None else None,
            ),
        )

    def _row(self, report_id: str) -> sqlite3.Row:
        row = self._conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if row is None:
            raise NotFound(f"Report {report_id} not found")
        return row

    @staticmethod
    def _summary(row: sqlite3.Row) -> dict:
        record = json.loads(row["record_json"])
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "status": row["status"],
            "model_label": row["model_label"],
            "final_label": row["final_label"],
            "uncertain": bool(row["uncertain"]),
            "model_only": bool(row["model_only"]),
            "model_version": row["model_version"],
            "subject": record.get("subject", ""),
            "sender_domain": record.get("sender", {}).get("domain", ""),
            "reviewer": row["reviewer"],
        }

    # ---------- reports ----------
    def create_report(self, report: dict) -> tuple[str, bool]:
        """Store a report. Returns (id, created). Re-reporting the same message returns the old id."""
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT id FROM reports WHERE reporter_ref = ? AND message_ref = ?",
                (report["reporter_ref"], report["message_ref"]),
            ).fetchone()
            if existing:
                return existing["id"], False
            report_id = uuid.uuid4().hex
            self._conn.execute(
                "INSERT INTO reports (id, created_at, reporter_ref, message_ref, status,"
                " model_label, uncertain, model_only, model_version, record_json,"
                " train_subject, train_body) VALUES (?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?)",
                (
                    report_id, self._clock(), report["reporter_ref"], report["message_ref"],
                    report["model_label"], int(report["uncertain"]), int(report["model_only"]),
                    report["model_version"], json.dumps(report["record"]),
                    report.get("train_subject", ""), report.get("train_body", ""),
                ),
            )
            self._audit(
                f"reporter:{report['reporter_ref'][:8]}", "report_created", report_id,
                after={"status": "new", "model_label": report["model_label"]},
            )
            return report_id, True

    def reporter_ref_of(self, report_id: str) -> str:
        """The keyed hash of whoever filed the report (never their name)."""
        with self._lock:
            return self._row(report_id)["reporter_ref"]

    def get_report(self, report_id: str) -> dict:
        with self._lock:
            row = self._row(report_id)
            audit = self._conn.execute(
                "SELECT ts, actor, action, before_json, after_json FROM audit_log"
                " WHERE report_id = ? ORDER BY id", (report_id,),
            ).fetchall()
        detail = self._summary(row)
        detail.update(
            record=json.loads(row["record_json"]),
            review_note=row["review_note"],
            reviewed_at=row["reviewed_at"],
            closed_at=row["closed_at"],
            history=[
                {
                    "ts": a["ts"], "actor": a["actor"], "action": a["action"],
                    "before": json.loads(a["before_json"]) if a["before_json"] else None,
                    "after": json.loads(a["after_json"]) if a["after_json"] else None,
                }
                for a in audit
            ],
        )
        return detail

    def list_reports(
        self,
        statuses: tuple[str, ...] | None = None,
        label: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        clauses, args = [], []
        if statuses:
            clauses.append(f"status IN ({','.join('?' * len(statuses))})")
            args.extend(statuses)
        if label:
            clauses.append("COALESCE(final_label, model_label) = ?")
            args.append(label)
        if since:
            clauses.append("created_at >= ?")
            args.append(since)
        if until:
            clauses.append("created_at <= ?")
            args.append(until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM reports {where} ORDER BY created_at DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(query, (*args, max(1, min(limit, 1000)))).fetchall()
        return [self._summary(r) for r in rows]

    # ---------- workflow ----------
    def claim(self, report_id: str, actor: str) -> dict:
        with self._lock, self._conn:
            row = self._row(report_id)
            if row["status"] != "new":
                raise InvalidTransition(f"Cannot claim a report that is {row['status']}")
            self._conn.execute(
                "UPDATE reports SET status = 'in_review', reviewer = ? WHERE id = ?",
                (actor, report_id),
            )
            self._audit(actor, "claimed", report_id, {"status": "new"}, {"status": "in_review"})
        return self.get_report(report_id)

    def resolve(
        self,
        report_id: str,
        actor: str,
        decision: str,
        final_label: str | None = None,
        note: str = "",
    ) -> dict:
        if decision not in ("confirm", "correct"):
            raise ReviewValidationError("decision must be 'confirm' or 'correct'")
        note = (note or "").strip()
        if len(note) > MAX_NOTE_CHARS:
            raise ReviewValidationError(f"note is longer than {MAX_NOTE_CHARS} characters")
        with self._lock, self._conn:
            row = self._row(report_id)
            if row["status"] != "in_review":
                raise InvalidTransition(f"Cannot resolve a report that is {row['status']}")
            model_label = row["model_label"]
            if decision == "confirm":
                final, status = model_label, "confirmed"
            else:
                if final_label not in LABELS:
                    raise ReviewValidationError(f"final_label must be one of {', '.join(LABELS)}")
                if final_label == model_label:
                    raise ReviewValidationError("final_label equals the verdict; use 'confirm'")
                final, status = final_label, "corrected"
            if final == "legitimate" and model_label != "legitimate" and not note:
                raise ReviewValidationError(
                    "A note is required when changing a phishing or spam verdict to legitimate"
                )
            self._conn.execute(
                "UPDATE reports SET status = ?, final_label = ?, review_note = ?, reviewer = ?,"
                " reviewed_at = ? WHERE id = ?",
                (status, final, note, actor, self._clock(), report_id),
            )
            self._audit(
                actor, "resolved", report_id,
                {"status": "in_review", "model_label": model_label},
                {"status": status, "final_label": final},
            )
        return self.get_report(report_id)

    def close(self, report_id: str, actor: str) -> dict:
        with self._lock, self._conn:
            row = self._row(report_id)
            if row["status"] not in ("confirmed", "corrected"):
                raise InvalidTransition(f"Cannot close a report that is {row['status']}")
            self._conn.execute(
                "UPDATE reports SET status = 'closed', closed_at = ? WHERE id = ?",
                (self._clock(), report_id),
            )
            self._audit(actor, "closed", report_id, {"status": row["status"]}, {"status": "closed"})
        return self.get_report(report_id)

    # ---------- metrics and feedback ----------
    def stats(self) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, model_label, final_label, model_version FROM reports"
            ).fetchall()
        by_status = {s: 0 for s in ALL_STATUSES}
        reviewed = false_pos = false_neg = confusion = 0
        for row in rows:
            by_status[row["status"]] += 1
            final, model = row["final_label"], row["model_label"]
            if final is None:
                continue
            reviewed += 1
            if final == "legitimate" and model != "legitimate":
                false_pos += 1
            elif final != "legitimate" and model == "legitimate":
                false_neg += 1
            elif final != model:
                confusion += 1  # phishing vs spam mix-ups
        return {
            "total": len(rows),
            "by_status": by_status,
            "open": by_status["new"] + by_status["in_review"],
            "reviewed": reviewed,
            "confirmed": sum(1 for r in rows if r["final_label"] and r["final_label"] == r["model_label"]),
            "false_positives": false_pos,
            "false_negatives": false_neg,
            "class_confusions": confusion,
            # Shares are among reviewed reports only. They are not population rates.
            "false_positive_share_of_reviewed": round(false_pos / reviewed, 4) if reviewed else None,
            "false_negative_share_of_reviewed": round(false_neg / reviewed, 4) if reviewed else None,
        }

    def feedback_rows(self) -> list[dict]:
        """Reviewed reports as labeled examples, in the same columns as scripts/build_dataset.py."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, final_label, train_subject, train_body, record_json FROM reports"
                " WHERE final_label IS NOT NULL AND (train_subject != '' OR train_body != '')"
                " ORDER BY created_at"
            ).fetchall()
        return [
            {
                "source": "feedback",
                "label": r["final_label"],
                "sender": json.loads(r["record_json"]).get("sender", {}).get("address_masked", ""),
                "subject": r["train_subject"],
                "body": r["train_body"],
                "content_hash": r["id"],
            }
            for r in rows
        ]

    # ---------- retention ----------
    def purge_older_than(self, days: int, actor: str = "system") -> int:
        """Delete reports older than `days`. The audit log keeps only the count, never content."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self._conn:
            cursor = self._conn.execute("DELETE FROM reports WHERE created_at < ?", (cutoff,))
            if cursor.rowcount:
                self._audit(actor, "purged", None, after={"deleted": cursor.rowcount, "older_than_days": days})
            return cursor.rowcount

    def audit_rows(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        return [dict(r) for r in rows]
