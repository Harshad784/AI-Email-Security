"""Per-user calibration: the user labels some of their own emails, and a small correction is fitted.

Privacy: a label is stored as the model's three scores plus a hashed reference to the message. The
email's text, subject and addresses are never stored here.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from app.models.baseline import LABELS
from app.models.calibration import Calibrator, fit_calibrator

MIN_LABELS = 20


class CalibrationError(Exception):
    """A request that cannot be completed. The message is safe to show to the user."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS calibration_labels (
    user_ref      TEXT NOT NULL,
    message_ref   TEXT NOT NULL,
    label         TEXT NOT NULL,
    p_legitimate  REAL NOT NULL,
    p_phishing    REAL NOT NULL,
    p_spam        REAL NOT NULL,
    model_version TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (user_ref, message_ref)
);
CREATE TABLE IF NOT EXISTS org_calibration (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    created_at     TEXT NOT NULL,
    created_by_ref TEXT NOT NULL,
    model_version  TEXT NOT NULL,
    n_examples     INTEGER NOT NULL,
    bias_json      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_calibrations (
    user_ref          TEXT PRIMARY KEY,
    created_at        TEXT NOT NULL,
    model_version     TEXT NOT NULL,
    n_examples        INTEGER NOT NULL,
    class_counts_json TEXT NOT NULL,
    bias_json         TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CalibrationStore:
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

    def add_label(self, user_ref: str, message_ref: str, label: str, probabilities: dict, model_version: str) -> None:
        if label not in LABELS:
            raise CalibrationError(f"label must be one of {', '.join(LABELS)}")
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO calibration_labels (user_ref, message_ref, label, p_legitimate,"
                " p_phishing, p_spam, model_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user_ref, message_ref, label, float(probabilities["legitimate"]),
                 float(probabilities["phishing"]), float(probabilities["spam"]),
                 model_version, self._clock()),
            )

    def labeled_refs(self, user_ref: str) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT message_ref FROM calibration_labels WHERE user_ref = ?", (user_ref,)
            ).fetchall()
        return {r["message_ref"] for r in rows}

    def usable(self, user_ref: str, model_version: str) -> list[dict]:
        """Labels made with the current model. Scores from an older model do not apply to this one."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT label, p_legitimate, p_phishing, p_spam FROM calibration_labels"
                " WHERE user_ref = ? AND model_version = ?", (user_ref, model_version),
            ).fetchall()
        return [dict(r) for r in rows]

    def status(self, user_ref: str, model_version: str) -> dict:
        with self._lock:
            total = self._conn.execute(
                "SELECT COUNT(*) AS n FROM calibration_labels WHERE user_ref = ?", (user_ref,)
            ).fetchone()["n"]
            saved = self._conn.execute(
                "SELECT created_at, model_version, n_examples FROM user_calibrations WHERE user_ref = ?",
                (user_ref,),
            ).fetchone()
        usable = self.usable(user_ref, model_version)
        counts = {label: sum(1 for r in usable if r["label"] == label) for label in LABELS}
        active = bool(saved and saved["model_version"] == model_version)
        return {
            "labeled": len(usable),
            "class_counts": counts,
            "stale_labels": total - len(usable),
            "min_labels": MIN_LABELS,
            "can_fit": len(usable) >= MIN_LABELS and sum(1 for v in counts.values() if v) >= 2,
            "active": active,
            "fitted_at": saved["created_at"] if saved else None,
            "fitted_for": saved["model_version"] if saved else None,
            "fitted_examples": saved["n_examples"] if saved else None,
            "outdated": bool(saved and not active),
        }

    def save_calibration(self, user_ref: str, model_version: str, calibrator: Calibrator, counts: dict) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO user_calibrations (user_ref, created_at, model_version, n_examples,"
                " class_counts_json, bias_json) VALUES (?, ?, ?, ?, ?, ?)",
                (user_ref, self._clock(), model_version, sum(counts.values()),
                 json.dumps(counts), json.dumps(calibrator.bias)),
            )

    def get_calibrator(self, user_ref: str, model_version: str) -> Calibrator | None:
        """The user's calibration, only if it was fitted for the model that is loaded now."""
        with self._lock:
            row = self._conn.execute(
                "SELECT model_version, bias_json, n_examples FROM user_calibrations WHERE user_ref = ?",
                (user_ref,),
            ).fetchone()
        if row is None or row["model_version"] != model_version:
            return None
        return Calibrator("bias", bias=json.loads(row["bias_json"]), meta={"n_examples": row["n_examples"], "source": "user"})

    # ---------- organization default ----------
    def publish_org(self, user_ref: str, model_version: str) -> None:
        """Publish this user's active calibration as the default for everyone who has none of their own.
        Only the three correction numbers are shared. No email, label or score leaves the user's account."""
        calibrator = self.get_calibrator(user_ref, model_version)
        if calibrator is None:
            raise CalibrationError("Apply your own calibration for the current model first.")
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO org_calibration (id, created_at, created_by_ref, model_version,"
                " n_examples, bias_json) VALUES (1, ?, ?, ?, ?, ?)",
                (self._clock(), user_ref, model_version, calibrator.meta["n_examples"], json.dumps(calibrator.bias)),
            )

    def get_org_calibrator(self, model_version: str) -> Calibrator | None:
        with self._lock:
            row = self._conn.execute("SELECT model_version, bias_json, n_examples FROM org_calibration WHERE id = 1").fetchone()
        if row is None or row["model_version"] != model_version:
            return None
        return Calibrator("bias", bias=json.loads(row["bias_json"]),
                          meta={"n_examples": row["n_examples"], "source": "org"})

    def org_status(self, model_version: str) -> dict:
        with self._lock:
            row = self._conn.execute("SELECT created_at, model_version, n_examples FROM org_calibration WHERE id = 1").fetchone()
        if row is None:
            return {"exists": False, "active": False, "outdated": False, "created_at": None, "n_examples": None}
        active = row["model_version"] == model_version
        return {"exists": True, "active": active, "outdated": not active,
                "created_at": row["created_at"], "n_examples": row["n_examples"]}

    def remove_org(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM org_calibration WHERE id = 1")

    def purge_labels_older_than(self, days: int) -> int:
        """Delete labels older than `days`. Fitted corrections stay until the user removes them."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self._conn:
            return self._conn.execute("DELETE FROM calibration_labels WHERE created_at < ?", (cutoff,)).rowcount

    def reset(self, user_ref: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM calibration_labels WHERE user_ref = ?", (user_ref,))
            self._conn.execute("DELETE FROM user_calibrations WHERE user_ref = ?", (user_ref,))


def fit_for_user(store: CalibrationStore, user_ref: str, model_version: str) -> dict:
    rows = store.usable(user_ref, model_version)
    if len(rows) < MIN_LABELS:
        raise CalibrationError(f"Label at least {MIN_LABELS} emails first ({len(rows)} so far).")
    labels = [r["label"] for r in rows]
    if len(set(labels)) < 2:
        raise CalibrationError("Label at least two different kinds of email (for example normal and spam).")

    proba = np.array([[r["p_legitimate"], r["p_phishing"], r["p_spam"]] for r in rows])
    calibrator = fit_calibrator(proba, labels, method="bias")
    counts = {label: labels.count(label) for label in LABELS if label in labels}
    store.save_calibration(user_ref, model_version, calibrator, counts)

    def accuracy(scores: np.ndarray) -> float:
        return float(np.mean([LABELS[i] == y for i, y in zip(scores.argmax(axis=1), labels, strict=True)]))

    return {
        "examples": len(rows),
        "class_counts": counts,
        "accuracy_before": round(accuracy(proba), 4),
        "accuracy_after": round(accuracy(calibrator.apply(proba)), 4),
        "note": "Accuracy is measured on the same emails you labeled, so it is optimistic.",
    }
