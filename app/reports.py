"""Build the redacted record that is stored when a user reports an email to security.

The record is built on the server from a message fetched with the user's own token, so a client
cannot forge one. It holds no raw body, no full addresses, and no link query strings.
"""
from __future__ import annotations

import hashlib
import hmac
from email.utils import parseaddr

from app.parsing.message import Message
from app.pipeline import preview_text
from app.privacy import mask_email, redact


def _ref(secret: str, *parts: str) -> str:
    return hmac.new(secret.encode(), ":".join(parts).encode(), hashlib.sha256).hexdigest()


hashed_ref = _ref  # public name for other modules that need keyed hashes


def reporter_ref(secret: str, username: str) -> str:
    return _ref(secret, "reporter", username.strip().lower())


def build_report(
    message: Message,
    analysis: dict,
    reporter_username: str,
    *,
    secret: str,
    user_note: str = "",
    text_chars: int = 2000,
) -> dict:
    name, address = parseaddr(message.from_raw)
    domain = address.rsplit("@", 1)[1].lower() if "@" in address else ""
    _, reply_to = parseaddr(message.reply_to)
    sender = analysis["sender"]

    ref = reporter_ref(secret, reporter_username)
    record = {
        "subject": redact(message.subject)[:200],
        "received": message.date,
        "snippet": redact(preview_text(message, 300)),
        "user_note": redact(user_note)[:500],
        "has_attachments": message.has_attachments or bool(message.attachments),
        "sender": {
            "name": redact(name)[:100],
            "address_masked": mask_email(address),
            "domain": domain,
            "reply_to_domain": reply_to.rsplit("@", 1)[1].lower() if "@" in reply_to else "",
            "spf": sender.get("spf"),
            "dkim": sender.get("dkim"),
            "dmarc": sender.get("dmarc"),
            "flags": sender.get("flags", []),
        },
        "links": [{"host": link["host"], "flags": link["flags"]} for link in analysis["links"]],
        "language": {
            "flags": analysis["language"]["flags"],
            "matches": analysis["language"]["matches"],
        },
        "verdict": {
            "label": analysis["label"],
            "probabilities": analysis["probabilities"],
            "uncertain": analysis["uncertain"],
            "model_only": analysis.get("model_only", False),
            "model_version": analysis["model_version"],
            "top_signals": analysis["top_signals"],
            "model_terms": analysis.get("model_terms", [])[:5],
        },
    }
    keep = max(0, text_chars)
    return {
        "reporter_ref": ref,
        "message_ref": _ref(secret, "message", ref, message.source_id or message.message_id),
        "model_label": analysis["label"],
        "uncertain": bool(analysis["uncertain"]),
        "model_only": bool(analysis.get("model_only", False)),
        "model_version": analysis["model_version"],
        "record": record,
        "train_subject": redact(message.subject, keep_urls=True)[:200] if keep else "",
        "train_body": redact(message.body_text, keep_urls=True)[:keep] if keep else "",
    }
