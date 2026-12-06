import sqlite3

from app.db import InvalidTransition, NotFound, ReviewStore, ReviewValidationError
from app.pipeline import analyze_message
from app.reports import build_report
from tests.helpers import load


def _report(name="phish_credential.eml", user="u@example.com", **overrides):
    message = load(name)
    report = build_report(message, analyze_message(message), user, secret="s")
    report.update(overrides)
    return report


def _fp_report(user="u@example.com"):
    """A report whose model verdict was phishing but that looks legitimate (a false positive)."""
    report = _report("ham_meeting.eml", user)
    report.update(model_label="phishing", uncertain=True, model_only=True)
    return report


def _in_review(store, report):
    report_id, _ = store.create_report(report)
    store.claim(report_id, "rev@example.com")
    return report_id


def test_create_and_dedupe():
    store = ReviewStore()
    first, created = store.create_report(_report())
    again, created_again = store.create_report(_report())
    assert created and not created_again and first == again
    other, created_other = store.create_report(_report(user="other@example.com"))
    assert created_other and other != first
    assert store.get_report(first)["status"] == "new"


def test_full_workflow_confirm():
    store = ReviewStore()
    report_id, _ = store.create_report(_report())
    assert store.claim(report_id, "rev@example.com")["status"] == "in_review"
    done = store.resolve(report_id, "rev@example.com", "confirm")
    assert done["status"] == "confirmed" and done["final_label"] == "phishing"
    assert store.close(report_id, "rev@example.com")["status"] == "closed"


def test_correction_to_legitimate_requires_a_note_and_counts_as_false_positive():
    store = ReviewStore()
    report_id = _in_review(store, _fp_report())
    try:
        store.resolve(report_id, "rev@example.com", "correct", "legitimate")
    except ReviewValidationError as exc:
        assert "note" in str(exc)
    else:
        raise AssertionError("expected a validation error")
    done = store.resolve(report_id, "rev@example.com", "correct", "legitimate", "Real notice")
    assert done["status"] == "corrected" and done["final_label"] == "legitimate"
    stats = store.stats()
    assert stats["false_positives"] == 1 and stats["false_negatives"] == 0
    assert stats["reviewed"] == 1 and stats["false_positive_share_of_reviewed"] == 1.0


def test_false_negative_and_class_confusion_are_counted():
    store = ReviewStore()
    fn = _in_review(store, _report("ham_meeting.eml", "a@example.com"))  # verdict: legitimate
    store.resolve(fn, "rev@example.com", "correct", "phishing")
    confusion = _in_review(store, _report("phish_credential.eml", "b@example.com"))
    store.resolve(confusion, "rev@example.com", "correct", "spam")
    stats = store.stats()
    assert stats["false_negatives"] == 1 and stats["class_confusions"] == 1


def test_invalid_transitions_and_inputs_are_rejected():
    store = ReviewStore()
    report_id, _ = store.create_report(_report())
    for call in (
        lambda: store.resolve(report_id, "r", "confirm"),  # not claimed yet
        lambda: store.close(report_id, "r"),
    ):
        try:
            call()
        except InvalidTransition:
            continue
        raise AssertionError("expected InvalidTransition")
    store.claim(report_id, "r")
    try:
        store.claim(report_id, "r")  # already claimed
    except InvalidTransition:
        pass
    else:
        raise AssertionError("expected InvalidTransition")
    for args in (("bogus", None), ("correct", "nonsense"), ("correct", "phishing")):
        try:
            store.resolve(report_id, "r", *args)  # last one equals the verdict
        except ReviewValidationError:
            continue
        raise AssertionError(f"expected ReviewValidationError for {args}")
    try:
        store.get_report("missing")
    except NotFound:
        pass
    else:
        raise AssertionError("expected NotFound")


def test_audit_log_records_every_action_and_is_append_only():
    store = ReviewStore()
    report_id = _in_review(store, _fp_report())
    store.resolve(report_id, "rev@example.com", "correct", "legitimate", "Real notice")
    store.close(report_id, "rev@example.com")
    actions = [h["action"] for h in store.get_report(report_id)["history"]]
    assert actions == ["report_created", "claimed", "resolved", "closed"]
    resolved = store.get_report(report_id)["history"][2]
    assert resolved["before"]["model_label"] == "phishing" and resolved["after"]["final_label"] == "legitimate"
    for statement in ("UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log"):
        try:
            store._conn.execute(statement)
        except sqlite3.DatabaseError as exc:
            assert "append-only" in str(exc)
        else:
            raise AssertionError(f"audit log accepted: {statement}")
    assert len(store.audit_rows()) == 4


def test_queue_lists_only_open_items_by_default_and_filters():
    store = ReviewStore()
    a, _ = store.create_report(_report("phish_credential.eml", "a@example.com"))
    b = _in_review(store, _fp_report("b@example.com"))
    store.resolve(b, "rev@example.com", "correct", "legitimate", "ok")
    open_items = store.list_reports(statuses=("new", "in_review"))
    assert [i["id"] for i in open_items] == [a]
    assert {i["id"] for i in store.list_reports()} == {a, b}
    assert [i["id"] for i in store.list_reports(label="legitimate")] == [b]  # final label wins
    assert store.list_reports(since="2999-01-01T00:00:00Z") == []
    item = open_items[0]
    assert item["subject"] and item["sender_domain"] == "paypa1-secure.xyz"


def test_feedback_rows_match_training_columns_and_use_final_label():
    store = ReviewStore()
    report_id = _in_review(store, _fp_report())
    assert store.feedback_rows() == []  # not reviewed yet
    store.resolve(report_id, "rev@example.com", "correct", "legitimate", "Real notice")
    rows = store.feedback_rows()
    assert len(rows) == 1
    row = rows[0]
    assert row["label"] == "legitimate" and row["source"] == "feedback"
    assert set(row) == {"source", "label", "sender", "subject", "body", "content_hash"}
    assert "planning meeting" in row["body"]


def test_purge_removes_old_reports_but_keeps_audit_without_content():
    store = ReviewStore(clock=lambda: "2020-01-01T00:00:00Z")
    report_id, _ = store.create_report(_report())
    assert store.purge_older_than(30) == 1
    assert store.list_reports() == []
    last = store.audit_rows()[-1]
    assert last["action"] == "purged" and "subject" not in (last["after_json"] or "")
    assert any(r["action"] == "report_created" for r in store.audit_rows())
    try:
        store.get_report(report_id)
    except NotFound:
        pass
    else:
        raise AssertionError("expected NotFound")


def test_the_reporter_reference_is_available_for_the_self_review_check():
    store = ReviewStore()
    report = _report(user="someone@example.com")
    report_id, _ = store.create_report(report)
    assert store.reporter_ref_of(report_id) == report["reporter_ref"]
    assert "someone@example.com" not in store.reporter_ref_of(report_id)
    try:
        store.reporter_ref_of("missing")
    except NotFound:
        return
    raise AssertionError("expected NotFound")
