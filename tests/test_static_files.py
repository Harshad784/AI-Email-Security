"""Guards for the web interface files. They need no web server, so they run everywhere."""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


def _read(name):
    return (STATIC / name).read_text(encoding="utf-8")


def test_all_interface_files_exist():
    for name in ("index.html", "app.js", "app.css"):
        assert (STATIC / name).is_file(), name


def test_script_never_builds_html_from_email_content():
    js = _read("app.js")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute(\"on"):
        assert forbidden not in js, f"app.js must not use {forbidden}"
    assert "textContent" in js or "createTextNode" in js


def test_page_works_under_a_strict_content_security_policy():
    html = _read("index.html")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "no inline scripts"
    assert not re.search(r"\son[a-z]+\s*=", html), "no inline event handlers"
    assert "<style" not in html and "style=" not in html, "no inline styles"
    assert 'src="/static/app.js"' in html and 'href="/static/app.css"' in html


def test_files_load_nothing_from_other_sites():
    for name in ("index.html", "app.js", "app.css"):
        text = _read(name)
        assert not re.search(r"https?://", text), f"{name} must not reference other sites"
        assert "@import" not in text


def test_sensitive_values_are_not_kept_in_browser_storage():
    js = _read("app.js")
    for storage in ("localStorage", "sessionStorage", "document.cookie", "indexedDB"):
        assert storage not in js
