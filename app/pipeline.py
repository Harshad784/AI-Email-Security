"""One entry point used by the API now, and by CSV import and the review queue later."""
from __future__ import annotations

import re

from app.explain import explain
from app.features import extract_signals
from app.features.links import URL_RE, defang
from app.models import classify
from app.parsing.html_utils import html_to_text
from app.parsing.message import Message

REASONS = {
    "sender:display_name_spoof": "the sender name does not match the sending domain",
    "sender:freemail_claims_company": "a free email address claims to be a company or role",
    "sender:reply_to_mismatch": "replies would go to a different domain",
    "sender:return_path_mismatch": "the return path domain differs from the sender",
    "sender:spf_fail": "the sender failed the SPF check",
    "sender:dkim_fail": "the sender failed the DKIM check",
    "sender:dmarc_fail": "the sender failed the DMARC check",
    "link:href_mismatch": "a link shows one address but goes to another",
    "link:ip_host": "a link points to a raw IP address",
    "link:userinfo_in_url": "a link hides its real destination after an @ sign",
    "link:punycode": "a link uses look-alike characters in its domain",
    "link:shortener": "a link uses a URL shortener",
    "link:suspicious_tld": "a link uses an unusual domain ending",
    "link:many_subdomains": "a link has an unusually long domain",
    "link:insecure_http": "a link is not encrypted (http)",
    "language:credential_request": "it asks for login or identity details",
    "language:gift_card": "it mentions gift cards",
    "language:urgency": "it pressures you to act quickly",
    "language:payment_request": "it asks for a payment or bank details",
    "language:generic_greeting": "it uses a generic greeting",
    "language:excessive_caps": "it uses excessive capital letters",
    "language:excessive_punctuation": "it uses excessive punctuation",
}


def build_summary(result: dict) -> str:
    reasons = [REASONS[s["signal"]] for s in result["top_signals"] if s["signal"] in REASONS][:3]
    if not reasons and result["label"] == "phishing" and result.get("model_terms"):
        reasons = ["its wording resembles known phishing emails"]
    because = "; ".join(reasons)
    if result.get("model_only"):
        return (
            "Not sure about this one, so send it to a reviewer. The wording resembles phishing "
            "emails, but nothing about the sender or links looks suspicious."
        )
    if result["uncertain"]:
        text = "Not sure about this one, so send it to a reviewer."
        if because:
            return f"{text} Signs found: {because}."
        wording = {"spam_with_phishing_probability", "legit_with_phishing_probability"}
        if wording & set(result.get("review_reasons") or []):
            return f"{text} Some of the wording resembles phishing emails."
        return text
    if result["label"] == "phishing":
        return f"Likely phishing, do not click anything and report it: {because}."
    if result["label"] == "spam":
        return "Looks like spam (unwanted bulk mail), with no clear sign of a phishing attempt."
    return "No strong signs of phishing found. This is not a guarantee that the email is safe."


def analyze_message(message: Message, calibrator=None) -> dict:
    signals = extract_signals(message)
    result = classify(signals, message, calibrator)
    full = {**result, "summary": build_summary(result), **signals}
    full["explanation"] = explain(full)  # two plain-language lines for the inbox
    return full


def preview_text(message: Message, length: int = 200) -> str:
    """Short inert preview. Any URL in the text is defanged so it cannot be clicked."""
    text = " ".join(message.body_text.split())[:length]
    return URL_RE.sub(lambda match: defang(match.group(0)), text)


MAX_BODY_CHARS = 20_000
_BLANK_LINES = re.compile(r"\n{3,}")
# Control characters, and the bidirectional overrides that can make text read in a misleading order.
_UNSAFE_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def display_body(message: Message, limit: int = MAX_BODY_CHARS) -> tuple[str, bool]:
    """The message as inert text for the reading pane. Returns (text, was_cut_short).

    HTML has already been reduced to text (scripts and styles dropped). Links are defanged, and
    control and direction-changing characters are removed.
    """
    # Prefer the HTML version (what Outlook shows) so the real link destinations can be shown. This also
    # avoids repeating the same content when an email carries both a plain-text and an HTML version.
    html_text = html_to_text(message.html_body, annotate_links=True) if message.html_body else ""
    text = (html_text or message.text_body).replace("\r\n", "\n").replace("\r", "\n")
    text = _UNSAFE_CHARS.sub("", text)
    text = _BLANK_LINES.sub("\n\n", text).strip()
    truncated = len(text) > limit
    return URL_RE.sub(lambda match: defang(match.group(0)), text[:limit]), truncated
