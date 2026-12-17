import copy
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.api import deps  # noqa: E402
from app.api.main import app  # noqa: E402
from app.auth import SessionStore  # noqa: E402
from app.db import CalibrationStore, ReviewStore  # noqa: E402
from app.models import classifier  # noqa: E402
from app.models.baseline import save_model, train_model  # noqa: E402
from tests.graph_fixtures import HAM, PHISH  # noqa: E402
from tests.synthetic import make_corpus  # noqa: E402

USER = "pat@example.com"


class FakeAuth:
    def get_access_token(self, session):
        return "test-token"


class FakeGraph:
    def __init__(self, items):
        self.items = items

    def list_inbox(self, limit):
        return self.items[:limit]

    def get_message(self, message_id):
        return next(i for i in self.items if i["id"] == message_id)


def _items(normal=14, phishy=10):
    out = []
    for i in range(normal):
        item = copy.deepcopy(HAM)
        item.update(id=f"h{i}", subject=f"Meeting notes {i}")
        out.append(item)
    for i in range(phishy):
        item = copy.deepcopy(PHISH)
        item.update(id=f"p{i}", subject=f"Verify your account {i}")
        out.append(item)
    return out


@contextmanager
def api(items=None, with_model=True, signed_in=True, username=USER):
    sessions, review, cal = SessionStore(), ReviewStore(), CalibrationStore()
    graph = FakeGraph(items or _items())
    app.dependency_overrides[deps.get_sessions] = lambda: sessions
    app.dependency_overrides[deps.get_auth] = lambda: FakeAuth()
    app.dependency_overrides[deps.get_graph_factory] = lambda: (lambda token: graph)
    app.dependency_overrides[deps.get_review_store] = lambda: review
    app.dependency_overrides[deps.get_calibration_store] = lambda: cal
    client = TestClient(app, follow_redirects=False)
    if signed_in:
        session = sessions.create()
        session.user = {"name": "Pat", "username": username, "account_type": "work"}
        client.cookies.set(deps.SESSION_COOKIE, session.id)
    with tempfile.TemporaryDirectory() as tmp:
        env = {"REPORT_HASH_SECRET": "test-secret"}
        if with_model:
            texts, labels = make_corpus(n_per_class=40)
            path = Path(tmp) / "model.joblib"
            save_model(train_model(texts, labels, min_df=1), path)
            env["MODEL_PATH"] = str(path)
        classifier.reset_model_cache()
        try:
            with mock.patch.dict(os.environ, env):
                classifier.reset_model_cache()
                yield client, cal
        finally:
            app.dependency_overrides.clear()
            classifier.reset_model_cache()


def test_everything_requires_sign_in():
    with api(signed_in=False) as (client, _):
        assert client.get("/calibration/status").status_code == 401
        assert client.get("/calibration/sample").status_code == 401
        assert client.post("/calibration/label", json={"message_id": "h0", "label": "spam"}).status_code == 401
        assert client.post("/calibration/fit").status_code == 401
        assert client.delete("/calibration/reset").status_code == 401


def test_without_a_trained_model_there_is_nothing_to_calibrate():
    with api(with_model=False) as (client, _):
        assert client.get("/calibration/status").json()["model_loaded"] is False
        assert client.get("/calibration/sample").status_code == 409
        assert client.post("/calibration/label", json={"message_id": "h0", "label": "spam"}).status_code == 409
        assert client.post("/calibration/fit").status_code == 409


def test_sample_returns_unlabeled_emails_without_scores_or_verdicts():
    with api() as (client, _):
        body = client.get("/calibration/sample?n=5").json()
    assert len(body["emails"]) == 5 and body["unlabeled_in_inbox"] == 24
    email = body["emails"][0]
    assert set(email) == {"id", "subject", "from", "received", "preview"}  # no verdict to bias the user
    assert "http://" not in str(body) and "https://" not in str(body)


def test_labeling_stores_scores_only_and_removes_the_email_from_later_samples():
    with api(items=_items(normal=3, phishy=0)) as (client, cal):
        first = client.post("/calibration/label", json={"message_id": "h0", "label": "legitimate"})
        again = client.post("/calibration/label", json={"message_id": "h0", "label": "spam"})  # changed mind
        ids = {e["id"] for e in client.get("/calibration/sample?n=10").json()["emails"]}
        stored = cal._conn.execute("SELECT * FROM calibration_labels").fetchall()
    assert first.status_code == 200 and first.json()["labeled"] == 1
    assert again.json()["labeled"] == 1 and again.json()["class_counts"]["spam"] == 1
    assert ids == {"h1", "h2"}
    assert len(stored) == 1 and "Meeting notes" not in str(tuple(stored[0]))


def test_invalid_label_is_rejected():
    with api() as (client, _):
        assert client.post("/calibration/label", json={"message_id": "h0", "label": "maybe"}).status_code == 422
        assert client.post("/calibration/label", json={"message_id": "", "label": "spam"}).status_code == 422


def test_full_flow_label_fit_and_use_the_calibration():
    with api() as (client, _):
        for i in range(14):
            client.post("/calibration/label", json={"message_id": f"h{i}", "label": "legitimate"})
        too_few = client.post("/calibration/fit")
        for i in range(10):
            last = client.post("/calibration/label", json={"message_id": f"p{i}", "label": "phishing"})
        before = client.get("/mail/messages?limit=24").json()["messages"][0]["analysis"]["model_version"]
        fitted = client.post("/calibration/fit")
        after = client.get("/mail/messages?limit=24").json()["messages"][0]["analysis"]["model_version"]
        detail = client.get("/mail/messages/h0").json()["analysis"]
        reset = client.delete("/calibration/reset")
        restored = client.get("/mail/messages?limit=24").json()["messages"][0]["analysis"]["model_version"]
    assert too_few.status_code == 422 and "at least" in too_few.json()["detail"]
    assert last.json()["can_fit"] is True and last.json()["labeled"] == 24
    assert fitted.status_code == 200 and fitted.json()["result"]["examples"] == 24
    assert fitted.json()["status"]["active"] is True
    assert not before.endswith("+user") and after.endswith("+user") and detail["model_version"].endswith("+user")
    assert reset.json()["labeled"] == 0 and reset.json()["active"] is False and not restored.endswith("+user")


def test_one_users_labels_do_not_affect_another_user():
    with api() as (client, cal):
        for i in range(14):
            client.post("/calibration/label", json={"message_id": f"h{i}", "label": "legitimate"})
        for i in range(10):
            client.post("/calibration/label", json={"message_id": f"p{i}", "label": "phishing"})
        client.post("/calibration/fit")
        other = TestClient(app, follow_redirects=False)
        session = app.dependency_overrides[deps.get_sessions]().create()
        session.user = {"name": "Sam", "username": "sam@example.com", "account_type": "work"}
        other.cookies.set(deps.SESSION_COOKIE, session.id)
        status = other.get("/calibration/status").json()
    assert status["labeled"] == 0 and status["active"] is False
    assert cal._conn.execute("SELECT COUNT(DISTINCT user_ref) FROM calibration_labels").fetchone()[0] == 1


def test_preview_shows_what_the_calibration_changed_and_needs_an_active_one():
    with api() as (client, _):
        before_fit = client.get("/calibration/preview")
        for i in range(14):
            client.post("/calibration/label", json={"message_id": f"h{i}", "label": "legitimate"})
        for i in range(10):
            client.post("/calibration/label", json={"message_id": f"p{i}", "label": "phishing"})
        client.post("/calibration/fit")
        preview = client.get("/calibration/preview?limit=24")
    assert before_fit.status_code == 409
    body = preview.json()
    assert preview.status_code == 200 and body["emails"] == 24
    assert sum(body["before"].values()) == sum(body["after"].values()) == 24
    assert set(body) == {"emails", "before", "after", "changed_count", "changed"}
    assert preview.headers["cache-control"] == "no-store"


def _calibrate_fully(client):
    for i in range(14):
        client.post("/calibration/label", json={"message_id": f"h{i}", "label": "legitimate"})
    for i in range(10):
        client.post("/calibration/label", json={"message_id": f"p{i}", "label": "phishing"})
    return client.post("/calibration/fit")


def _second_user(name="sam@example.com"):
    other = TestClient(app, follow_redirects=False)
    session = app.dependency_overrides[deps.get_sessions]().create()
    session.user = {"name": name, "username": name, "account_type": "work"}
    other.cookies.set(deps.SESSION_COOKIE, session.id)
    return other


def test_status_says_whether_you_use_your_own_calibration_the_default_or_none():
    with api() as (client, _):
        assert client.get("/calibration/status").json()["using"] == "none"
        _calibrate_fully(client)
        status = client.get("/calibration/status").json()
    assert status["using"] == "user" and status["org"]["exists"] is False


def test_reviewers_publish_a_default_that_users_without_their_own_receive():
    with mock.patch.dict(os.environ, {"REVIEWER_USERNAMES": USER}):
        with api() as (client, _):
            before = client.post("/calibration/org/publish")  # nothing to publish yet
            _calibrate_fully(client)
            published = client.post("/calibration/org/publish")
            other = _second_user()
            other_status = other.get("/calibration/status").json()
            other_version = other.get("/mail/messages?limit=24").json()["messages"][0]["analysis"]["model_version"]
            own_version = client.get("/mail/messages?limit=24").json()["messages"][0]["analysis"]["model_version"]
            removed = client.delete("/calibration/org")
            after = other.get("/calibration/status").json()
    assert before.status_code == 422 and published.status_code == 200
    assert published.json()["org"]["exists"] and published.json()["org"]["active"]
    assert other_status["using"] == "org" and other_status["labeled"] == 0
    assert other_version.endswith("+org") and own_version.endswith("+user")  # your own always wins
    assert removed.status_code == 200 and after["using"] == "none"


def test_only_reviewers_can_publish_or_remove_the_default():
    with mock.patch.dict(os.environ, {"REVIEWER_USERNAMES": "someone.else@example.com"}):
        with api() as (client, _):
            _calibrate_fully(client)
            assert client.post("/calibration/org/publish").status_code == 403
            assert client.delete("/calibration/org").status_code == 403


def test_preview_works_for_a_user_on_the_organization_default():
    with mock.patch.dict(os.environ, {"REVIEWER_USERNAMES": USER}):
        with api() as (client, _):
            _calibrate_fully(client)
            client.post("/calibration/org/publish")
            preview = _second_user().get("/calibration/preview?limit=24")
    assert preview.status_code == 200 and preview.json()["emails"] == 24
