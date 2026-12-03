"""Redaction and output-safety helpers for anything that is stored or exported."""
from __future__ import annotations

import re

from app.features.links import URL_RE, defang

_URL_SPLIT = re.compile("(" + URL_RE.pattern + ")", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)")
_SECRET = re.compile(
    r"(?i)\b(code|otp|pin|passcode|password)(\s*(?:is|:|=)?\s*)(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,}"
)
_LONG_DIGITS = re.compile(r"\b\d{6,}\b")


def _strip_query(url: str) -> str:
    """Query strings and fragments often carry tokens (reset links, tracking ids)."""
    return url.split("#", 1)[0].split("?", 1)[0]


def _redact_plain(text: str) -> str:
    text = _CARD.sub("[card]", text)
    text = _EMAIL.sub("[email]", text)
    text = _PHONE.sub("[number]", text)
    text = _SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    return _LONG_DIGITS.sub("[number]", text)


def redact(text: str, *, keep_urls: bool = False) -> str:
    """Mask emails, card-like and phone-like numbers, codes, and long digit strings.

    URLs lose their query string and fragment. They are defanged unless keep_urls is True
    (kept so stored text still looks like what the model sees at analysis time).
    """
    parts = _URL_SPLIT.split(text or "")
    out: list[str] = []
    for index, part in enumerate(parts):
        if index % 2 == 1:  # a URL
            cleaned = _strip_query(part)
            out.append(cleaned if keep_urls else defang(cleaned))
        else:
            out.append(_redact_plain(part))
    return "".join(out)


def mask_email(address: str) -> str:
    """alice@example.com -> a***@example.com"""
    if "@" not in address:
        return address
    local, domain = address.rsplit("@", 1)
    return f"{local[:1]}***@{domain}" if local else f"***@{domain}"


def csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection: cells starting with = + - @ are prefixed."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
