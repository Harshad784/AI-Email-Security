from contextlib import contextmanager

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.api import deps  # noqa: E402
from app.api.main import app  # noqa: E402
from app.auth import SessionStore  # noqa: E402
from tests.helpers import raw  # noqa: E402


@contextmanager
def api(signed_in=True):
    sessions = SessionStore()
    app.dependency_overrides[deps.get_sessions] = lambda: sessions
    client = TestClient(app, follow_redirects=False)
    if signed_in:
        session = sessions.create()
        session.user = {"name": "Pat", "username": "pat@example.com", "account_type": "work"}
        client.cookies.set(deps.SESSION_COOKIE, session.id)
    try:
        yield client
    finally:
        app.dependency_overrides.clear()


def test_health_needs_no_sign_in():
    with api(signed_in=False) as client:
        response = client.get("/health")
    assert response.status_code == 200 and response.json() == {"status": "ok"}


def test_analyze_phish_contract():
    with api() as client:
        response = client.post("/analyze", json={"raw_email": raw("phish_credential.eml")})
    assert response.status_code == 200
    body = response.json()
    assert body["label"] == "phishing"
    for key in ("probabilities", "uncertain", "summary", "links", "sender", "language", "model_version"):
        assert key in body
    assert "http://" not in response.text and "https://" not in response.text  # links are defanged


def test_analyze_rejects_empty_and_garbage():
    with api() as client:
        assert client.post("/analyze", json={"raw_email": ""}).status_code == 422
        assert client.post("/analyze", json={"raw_email": "no headers here"}).status_code == 422


def test_analyze_needs_sign_in():
    with api(signed_in=False) as client:
        assert client.post("/analyze", json={"raw_email": raw("phish_credential.eml")}).status_code == 401


def test_analyze_refuses_oversized_input_before_parsing_it():
    with api() as client:
        assert client.post("/analyze", json={"raw_email": "x" * 5_000_001}).status_code == 422
