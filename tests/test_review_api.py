import copy
import os
from contextlib import contextmanager
from unittest import mock

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.api import deps  # noqa: E402
from app.api.main import app  # noqa: E402
from app.auth import SessionStore  # noqa: E402
from app.db import CalibrationStore, ReviewStore  # noqa: E402
from tests.graph_fixtures import HAM, PHISH  # noqa: E402

REVIEWER = "pat@example.com"


class FakeAuth:
    def get_access_token(self, session):
        return "test-token"


class FakeGraph:
    def __init__(self, items):
        self.items = items

    def get_message(self, message_id):
        return next(i for i in self.items if i["id"] == message_id)


@contextmanager
def api(username=REVIEWER, items=None, signed_in=True):
    store, sessions = ReviewStore(), SessionStore()
    graph = FakeGraph(items or [PHISH, HAM])
    app.dependency_overrides[deps.get_sessions] = lambda: sessions
    app.dependency_overrides[deps.get_auth] = lambda: FakeAuth()
    app.dependency_overrides[deps.get_graph_factory] = lambda: (lambda token: graph)
    app.dependency_overrides[deps.get_review_store] = lambda: store
    app.dependency_overrides[deps.get_calibration_store] = lambda: CalibrationStore()
    client = TestClient(app, follow_redirects=False)
    if signed_in:
        session = sessions.create()
        session.user = {"name": "Pat", "username": username, "account_type": "work"}
        client.cookies.set(deps.SESSION_COOKIE, session.id)
    try:
        with mock.patch.dict(os.environ, {"REVIEWER_USERNAMES": REVIEWER}):
            yield client, store
    finally:
        app.dependency_overrides.clear()


def _report(client, item=PHISH, note=""):
    return client.post(f"/mail/messages/{item['id']}/report", json={"note": note})


def test_everything_requires_sign_in():
    with api(signed_in=False) as (client, _):
        assert _report(client).status_code == 401
        for path in ("/review/queue", "/review/stats", "/export/incidents.csv", "/export/feedback.csv"):
            assert client.get(path).status_code == 401


def test_report_creates_a_record_once_and_returns_no_content():
    with api() as (client, store):
        first = _report(client, note="suspicious, from bob@example.com")
        again = _report(client)
    assert first.status_code == 200
    body = first.json()
    assert body["status"] == "new" and body["already_reported"] is False
    assert again.json()["already_reported"] is True and again.json()["report_id"] == body["report_id"]
    assert len(store.list_reports()) == 1
    assert "Dear customer" not in first.text and "bob@example.com" not in first.text


def test_report_without_a_body_is_accepted():
    with api() as (client, _):
        assert client.post(f"/mail/messages/{PHISH['id']}/report").status_code == 200


def test_non_reviewers_cannot_see_the_queue():
    with api(username="someone.else@example.com") as (client, _):
        assert _report(client).status_code == 200  # any signed-in user can report
        assert client.get("/review/queue").status_code == 403
        assert client.get("/auth/me").json()["is_reviewer"] is False


def test_reviewer_flow_from_report_to_feedback_export():
    with api() as (client, store):
        report_id = _report(client, HAM).json()["report_id"]  # a legitimate email
        # pretend the model had called it phishing
        store._conn.execute("UPDATE reports SET model_label = 'phishing', uncertain = 1")
        store._conn.commit()

        assert client.get("/auth/me").json()["is_reviewer"] is True
        queue = client.get("/review/queue").json()
        assert queue["count"] == 1 and queue["items"][0]["id"] == report_id

        detail = client.get(f"/review/{report_id}").json()
        assert detail["status"] == "new" and "sender" in detail["record"]

        assert client.post(f"/review/{report_id}/resolve", json={"decision": "confirm"}).status_code == 409
        assert client.post(f"/review/{report_id}/claim").json()["status"] == "in_review"
        no_note = client.post(
            f"/review/{report_id}/resolve", json={"decision": "correct", "final_label": "legitimate"}
        )
        assert no_note.status_code == 422
        done = client.post(
            f"/review/{report_id}/resolve",
            json={"decision": "correct", "final_label": "legitimate", "note": "Genuine team email"},
        )
        assert done.status_code == 200 and done.json()["final_label"] == "legitimate"

        stats = client.get("/review/stats").json()
        assert stats["false_positives"] == 1 and stats["reviewed"] == 1

        feedback = client.get("/export/feedback.csv")
        assert feedback.status_code == 200 and feedback.headers["content-type"].startswith("text/csv")
        assert feedback.text.splitlines()[0] == "source,label,sender,subject,body,content_hash"
        assert "legitimate" in feedback.text and "planning meeting" in feedback.text

        assert client.post(f"/review/{report_id}/close").json()["status"] == "closed"
        history = client.get(f"/review/{report_id}").json()["history"]
        assert [h["action"] for h in history] == ["report_created", "claimed", "resolved", "closed"]


def test_unknown_report_and_bad_status_filter():
    with api() as (client, _):
        assert client.get("/review/doesnotexist").status_code == 404
        assert client.post("/review/doesnotexist/claim").status_code == 404
        assert client.get("/review/queue?status=bogus").status_code == 422
        assert client.get("/review/stats").status_code == 200  # fixed paths are not read as ids


def test_incident_export_filters_and_neutralizes_formulas():
    evil = copy.deepcopy(HAM)
    evil["id"] = "evil-1"
    evil["subject"] = "=HYPERLINK(\"http://evil.example\",\"click\")"
    with api(items=[PHISH, evil]) as (client, _):
        _report(client, PHISH)
        _report(client, evil)
        everything = client.get("/export/incidents.csv")
        only_new = client.get("/export/incidents.csv?status=new&label=phishing")
        nothing = client.get("/export/incidents.csv?status=closed")
    assert everything.status_code == 200
    assert everything.text.splitlines()[0].startswith("id,created_at,status")
    assert "'=HYPERLINK" in everything.text and ",=HYPERLINK" not in everything.text
    assert "paypa1-secure.xyz" in only_new.text
    assert len(nothing.text.strip().splitlines()) == 1  # header only


def test_reviewers_cannot_review_their_own_reports_when_switched_off():
    other_name = "other@example.com"
    with api() as (client, _):
        report_id = _report(client).json()["report_id"]
        with mock.patch.dict(os.environ, {"ALLOW_SELF_REVIEW": "false",
                                          "REVIEWER_USERNAMES": f"{REVIEWER},{other_name}"}):
            own = client.post(f"/review/{report_id}/claim")
            other = TestClient(app, follow_redirects=False)
            session = app.dependency_overrides[deps.get_sessions]().create()
            session.user = {"name": "Other", "username": other_name, "account_type": "work"}
            other.cookies.set(deps.SESSION_COOKIE, session.id)
            claimed = other.post(f"/review/{report_id}/claim")
            own_resolve = client.post(f"/review/{report_id}/resolve", json={"decision": "confirm"})
    assert own.status_code == 403 and "filed" in own.json()["detail"]
    assert own_resolve.status_code == 403
    assert claimed.status_code == 200 and claimed.json()["status"] == "in_review"


def test_self_review_is_allowed_by_default_for_solo_testing():
    with api() as (client, _):
        report_id = _report(client).json()["report_id"]
        assert client.post(f"/review/{report_id}/claim").status_code == 200
