import json

from app.parsing.message import Message
from app.pipeline import analyze_message
from app.reports import build_report, reporter_ref
from tests.graph_fixtures import PHISH
from tests.helpers import load

SECRET = "test-secret"


def _report(message=None, user="reviewer@example.com", **kwargs):
    message = message or load("phish_credential.eml")
    return build_report(message, analyze_message(message), user, secret=SECRET, **kwargs)


def test_report_contains_no_raw_addresses_urls_or_body():
    message = load("phish_credential.eml")
    report = _report(message, user_note="Got this from alice@example.com, call 555-123-4567")
    blob = json.dumps(report)
    assert "support@paypa1-secure.xyz" not in blob  # sender address is masked
    assert "helpdesk.recovery@gmail.com" not in blob  # reply-to keeps only its domain
    assert "alice@example.com" not in blob and "555-123-4567" not in blob  # user note redacted
    assert "http://" not in json.dumps(report["record"])  # links keep host and flags only
    assert report["record"]["sender"]["address_masked"] == "s***@paypa1-secure.xyz"
    assert report["record"]["sender"]["reply_to_domain"] == "gmail.com"
    assert report["record"]["links"][0]["host"]


def test_report_carries_verdict_and_evidence():
    report = _report()
    assert report["model_label"] == "phishing" and report["uncertain"] is False
    assert {"spf_fail", "dmarc_fail"} <= set(report["record"]["sender"]["flags"])
    assert "urgency" in report["record"]["language"]["flags"]
    assert report["record"]["verdict"]["model_version"]


def test_references_are_hashed_stable_and_per_user():
    a1, a2 = _report(user="a@example.com"), _report(user="a@example.com")
    b = _report(user="b@example.com")
    assert a1["reporter_ref"] == a2["reporter_ref"] == reporter_ref(SECRET, "A@example.com")
    assert a1["message_ref"] == a2["message_ref"]
    assert a1["reporter_ref"] != b["reporter_ref"] and a1["message_ref"] != b["message_ref"]
    assert "a@example.com" not in a1["reporter_ref"]


def test_training_text_is_redacted_and_bounded():
    msg = Message(subject="Hello bob@example.com", text_body="Your code is 998877. " + "word " * 1000)
    report = _report(msg)
    assert "bob@example.com" not in report["train_subject"]
    assert "998877" not in report["train_body"]
    assert len(report["train_body"]) <= 2000


def test_training_text_can_be_disabled():
    report = _report(text_chars=0)
    assert report["train_subject"] == "" and report["train_body"] == ""


def test_graph_message_id_is_not_stored_in_clear():
    from app.sources import graph_to_message

    report = _report(graph_to_message(PHISH))
    assert PHISH["id"] not in json.dumps(report)
