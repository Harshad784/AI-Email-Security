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
from app.db import CalibrationStore  # noqa: E402
from app.sources import GraphThrottled, GraphUnauthorized  # noqa: E402
from tests.graph_fixtures import HAM, PHISH, WITH_ATTACHMENT  # noqa: E402

LOGIN_URL = "https://login.example/authorize?x=1"


class FakeAuth:
    def start_login(self, session):
        return LOGIN_URL

    def finish_login(self, session, params):
        session.user = {"name": "Pat", "username": "pat@example.com", "account_type": "work"}
        return session.user

    def get_access_token(self, session):
        return "test-token"


class FakeGraph:
    def __init__(self, items=None, error=None):
        self.items, self.error = items or [], error

    last_folder = None

    def list_inbox(self, limit):
        if self.error:
            raise self.error
        return self.items[:limit]

    last_offset = None

    def list_folder(self, folder, limit, offset=0):
        self.last_folder, self.last_offset = folder, offset
        return self.list_inbox(limit)

    def get_message(self, message_id):
        if self.error:
            raise self.error
        return next(i for i in self.items if i["id"] == message_id)


@contextmanager
def client_with(graph=None, signed_in=True):
    store = SessionStore()
    app.dependency_overrides[deps.get_sessions] = lambda: store
    app.dependency_overrides[deps.get_auth] = lambda: FakeAuth()
    app.dependency_overrides[deps.get_graph_factory] = lambda: (lambda token: graph or FakeGraph())
    app.dependency_overrides[deps.get_calibration_store] = lambda: CalibrationStore()
    client = TestClient(app, follow_redirects=False)
    if signed_in:
        session = store.create()
        FakeAuth().finish_login(session, {})
        client.cookies.set(deps.SESSION_COOKIE, session.id)
    try:
        yield client, store
    finally:
        app.dependency_overrides.clear()


def test_mail_endpoints_require_sign_in():
    with client_with(signed_in=False) as (client, _):
        assert client.get("/mail/messages").status_code == 401
        assert client.get("/mail/messages/abc").status_code == 401
        assert client.get("/auth/me").status_code == 401


def test_list_messages_returns_verdicts_and_leaks_nothing():
    graph = FakeGraph([PHISH, HAM, WITH_ATTACHMENT])
    with client_with(graph) as (client, _):
        response = client.get("/mail/messages?limit=10")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 3 and body["account"]["account_type"] == "work"
    first = body["messages"][0]
    assert first["analysis"]["label"] == "phishing"
    assert body["messages"][1]["analysis"]["label"] == "legitimate"
    assert body["messages"][2]["has_attachments"] is True
    assert "http://" not in response.text and "https://" not in response.text  # links defanged
    assert "access_token" not in response.text and "html" not in first  # no raw bodies or tokens


def test_single_message_returns_full_evidence():
    with client_with(FakeGraph([PHISH])) as (client, _):
        response = client.get(f"/mail/messages/{PHISH['id']}")
    assert response.status_code == 200
    analysis = response.json()["analysis"]
    assert {"links", "sender", "language"} <= set(analysis)
    assert "http://" not in response.text


def test_throttling_maps_to_429_with_retry_after():
    with client_with(FakeGraph(error=GraphThrottled(9))) as (client, _):
        response = client.get("/mail/messages")
    assert response.status_code == 429 and response.headers["retry-after"] == "9"


def test_rejected_token_maps_to_401():
    with client_with(FakeGraph(error=GraphUnauthorized("no", 401))) as (client, _):
        assert client.get("/mail/messages").status_code == 401


def test_login_redirects_to_microsoft_with_safe_cookie():
    with client_with(signed_in=False) as (client, _):
        response = client.get("/auth/login")
    assert response.status_code == 302 and response.headers["location"] == LOGIN_URL
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_callback_signs_in_and_rotates_the_session_id():
    with client_with(signed_in=False) as (client, store):
        login = client.get("/auth/login")
        old_id = login.cookies[deps.SESSION_COOKIE]
        callback = client.get("/auth/callback?code=c&state=s")
        assert callback.status_code == 302
        assert callback.headers["location"] == "/"  # signed-in users land on the inbox page
        new_id = callback.cookies[deps.SESSION_COOKIE]
        assert new_id != old_id and store.get(old_id) is None
        me = client.get("/auth/me")
    assert me.status_code == 200 and me.json()["name"] == "Pat"


def test_callback_without_a_login_session_is_rejected():
    with client_with(signed_in=False) as (client, _):
        assert client.get("/auth/callback?code=c&state=s").status_code == 400


def test_logout_ends_the_session():
    with client_with() as (client, store):
        assert client.get("/auth/me").status_code == 200
        assert client.post("/auth/logout").status_code == 200
        assert client.get("/auth/me").status_code == 401


def test_sign_in_reports_503_when_not_configured():
    app.dependency_overrides[deps.get_sessions] = lambda: SessionStore()
    try:
        with mock.patch.dict(os.environ, {"MS_CLIENT_ID": "", "MS_CLIENT_SECRET": ""}):
            response = TestClient(app, follow_redirects=False).get("/auth/login")
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 503


def test_folder_choice_reaches_the_graph_client_and_defaults_to_the_inbox():
    graph = FakeGraph([HAM])
    with client_with(graph) as (client, _):
        assert client.get("/mail/messages").status_code == 200
        assert graph.last_folder is None  # the default path is the plain inbox call
        assert client.get("/mail/messages?folder=junk").status_code == 200
        assert graph.last_folder == "junk"
        assert client.get("/mail/messages?folder=sent").status_code == 422  # only inbox and junk are readable


def test_detail_includes_the_defanged_message_text_but_the_list_does_not():
    with client_with(FakeGraph([PHISH])) as (client, _):
        listing = client.get("/mail/messages").json()["messages"][0]
        detail = client.get(f"/mail/messages/{PHISH['id']}")
    body = detail.json()
    assert "body" not in listing  # the list shows previews only
    assert "Dear customer" in body["body"] and body["body_truncated"] is False
    assert "hxxp://198[.]51[.]100[.]7" in body["body"] and "[link goes to" in body["body"]
    assert "http://" not in detail.text and "https://" not in detail.text
    assert detail.headers["cache-control"] == "no-store"


def test_the_inbox_loads_in_pages_and_says_where_each_page_starts():
    graph = FakeGraph([HAM])
    with client_with(graph) as (client, _):
        first = client.get("/mail/messages?limit=5")
        later = client.get("/mail/messages?limit=5&offset=10")
        bad = client.get("/mail/messages?limit=5&offset=-1")
    assert first.json()["offset"] == 0 and later.json()["offset"] == 10
    assert graph.last_offset == 10 and graph.last_folder == "inbox"  # a later page uses the folder call
    assert bad.status_code == 422
