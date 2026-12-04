import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.api.main import app  # noqa: E402

client = TestClient(app, follow_redirects=False)


def test_home_page_is_served_with_strict_security_headers():
    response = client.get("/")
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/html")
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "frame-ancestors 'none'" in policy and "default-src 'none'" in policy
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "Email Analyzer" in response.text


def test_script_and_stylesheet_are_served_with_the_right_types():
    assert client.get("/static/app.js").headers["content-type"].startswith("text/javascript")
    assert client.get("/static/app.css").headers["content-type"].startswith("text/css")
    assert client.get("/static/app.js").headers["content-security-policy"]


def test_only_the_known_files_can_be_fetched():
    for path in ("/static/secret.txt", "/static/..%2Fconfig.py", "/static/%2e%2e/config.py", "/static/"):
        assert client.get(path).status_code in (404, 405), path


def test_api_docs_are_not_given_the_page_policy():
    assert "content-security-policy" not in client.get("/docs").headers  # Swagger needs its CDN scripts


def test_mail_data_is_never_cached_by_the_browser():
    for path in ("/mail/messages", "/review/queue", "/auth/me", "/export/feedback.csv"):
        response = client.get(path)
        assert response.status_code in (401, 403, 503), path
        assert response.headers["cache-control"] == "no-store", path
    assert client.get("/health").headers["x-content-type-options"] == "nosniff"


def test_home_page_is_not_listed_as_an_api_endpoint():
    assert "/" not in client.get("/openapi.json").json()["paths"]
