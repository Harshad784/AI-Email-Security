import os
from unittest import mock

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.api import deps  # noqa: E402
from app.api.main import app  # noqa: E402
from app.auth import SessionStore  # noqa: E402


class FakeAuth:
    def start_login(self, session):
        return "https://login.example/authorize"


def _signed_in_client(sessions):
    session = sessions.create()
    session.user = {"name": "Pat", "username": "pat@example.com", "account_type": "work"}
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(deps.SESSION_COOKIE, session.id)
    return client


def test_cross_site_changes_are_blocked_but_normal_requests_work():
    sessions = SessionStore()
    app.dependency_overrides[deps.get_sessions] = lambda: sessions
    try:
        client = _signed_in_client(sessions)
        evil = client.post("/auth/logout", headers={"Origin": "https://evil.example"})
        opaque = client.post("/auth/logout", headers={"Origin": "null"})
        read_only = client.get("/health", headers={"Origin": "https://evil.example"})  # reading is not blocked
        same_site = client.post("/auth/logout", headers={"Origin": "http://testserver"})
        plain = _signed_in_client(sessions).post("/auth/logout")  # no Origin header: a command-line client
    finally:
        app.dependency_overrides.clear()
    assert evil.status_code == 403 and "Cross-site" in evil.json()["detail"]
    assert opaque.status_code == 403
    assert read_only.status_code == 200
    assert same_site.status_code == 200 and plain.status_code == 200


def test_a_blocked_request_changes_nothing():
    sessions = SessionStore()
    app.dependency_overrides[deps.get_sessions] = lambda: sessions
    try:
        client = _signed_in_client(sessions)
        client.post("/auth/logout", headers={"Origin": "https://evil.example"})
        still_signed_in = client.get("/auth/me")
    finally:
        app.dependency_overrides.clear()
    assert still_signed_in.status_code == 200


def test_strict_transport_security_is_sent_only_for_https_deployments():
    client = TestClient(app)
    assert "strict-transport-security" not in client.get("/health").headers
    with mock.patch.dict(os.environ, {"SESSION_COOKIE_SECURE": "true"}):
        assert "max-age=" in client.get("/health").headers["strict-transport-security"]


def test_sign_in_is_refused_instead_of_filling_the_server_when_the_store_is_full():
    sessions = SessionStore(max_sessions=2)
    for _ in range(2):
        sessions.create().user = {"name": "Someone", "username": "x@example.com", "account_type": "work"}
    app.dependency_overrides[deps.get_sessions] = lambda: sessions
    app.dependency_overrides[deps.get_auth] = lambda: FakeAuth()
    try:
        response = TestClient(app, follow_redirects=False).get("/auth/login")
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 503 and "Try again" in response.json()["detail"]
