"""A two-line explanation in everyday words. No technical terms, no scores.

Line 1 says what the email looks like and what to do. Line 2 says why. The reasons come from the same
checks the evidence cards show, in a fixed order of importance, so the wording is predictable.
"""
from __future__ import annotations

# (importance, plain wording). Higher importance is mentioned first.
LINK = {
    "href_mismatch": (90, "a link says it goes to one website but really goes to another"),
    "userinfo_in_url": (85, "a link hides where it really goes"),
    "ip_host": (80, "a link leads to a string of numbers instead of a real website name"),
    "punycode": (70, "a link uses look-alike letters to imitate a real website"),
    "shortener": (40, "a link is shortened so you cannot see where it goes"),
    "suspicious_tld": (30, "a link ends in an unusual web address"),
    "many_subdomains": (20, "a link has an oddly long web address"),
    "long_url": (20, "a link has an oddly long web address"),
}
SENDER = {
    "display_name_spoof": (85, "the sender's name does not match the address it really came from"),
    "freemail_claims_company": (60, "it claims to be a company but comes from a free email address"),
    "missing_from": (50, "it has no sender address"),
    "reply_to_mismatch": (35, "replies would go to a different address than the sender's"),
}
AUTH_FAILED = (75, "the sender failed the security checks that prove who sent it")
LANGUAGE = {
    "credential_request": (82, "it asks for your password or personal details"),
    "gift_card": (80, "it asks for gift cards"),
    "payment_request": (70, "it asks for money or bank details"),
    "urgency": (65, "it pushes you to act quickly"),
    "generic_greeting": (25, "it does not use your name"),
    "excessive_caps": (20, "it shouts in capital letters"),
    "excessive_punctuation": (20, "it uses too many exclamation marks"),
}
WORDING_ONLY = (30, "its wording is similar to known scam emails")


def reasons_in_plain_words(analysis: dict) -> list[str]:
    """The distinct reasons found, most important first."""
    found: dict[str, int] = {}

    def add(entry: tuple[int, str]) -> None:
        importance, text = entry
        found[text] = max(found.get(text, 0), importance)

    for link in analysis.get("links") or []:
        for flag in link.get("flags", []):
            if flag in LINK:
                add(LINK[flag])
    sender = analysis.get("sender") or {}
    for flag in sender.get("flags", []):
        if flag in SENDER:
            add(SENDER[flag])
    if any(flag in sender.get("flags", []) for flag in ("spf_fail", "dkim_fail", "dmarc_fail")):
        add(AUTH_FAILED)
    for flag in (analysis.get("language") or {}).get("flags", []):
        if flag in LANGUAGE:
            add(LANGUAGE[flag])
    return sorted(found, key=lambda text: (-found[text], text))


def _join(reasons: list[str]) -> str:
    top = reasons[:2]
    return top[0] if len(top) == 1 else f"{top[0]} and {top[1]}"


def _sender_checks_passed(analysis: dict) -> bool:
    sender = analysis.get("sender") or {}
    return all(sender.get(key) == "pass" for key in ("spf", "dkim", "dmarc"))


def _good_signs(analysis: dict) -> str:
    if _sender_checks_passed(analysis):
        links = analysis.get("links") or []
        return ("the sender passed the security checks and its links look normal" if links
                else "the sender passed the security checks and it has no risky links")
    return "nothing suspicious was found in the sender, the links or the wording"


def explain(analysis: dict) -> dict:
    """Two short lines for anyone to read: what it looks like, and why."""
    reasons = reasons_in_plain_words(analysis)
    label = analysis.get("label")

    if analysis.get("uncertain"):
        line1 = "Not sure about this one. Ask someone to take a quick look before you click anything."
        if reasons:
            line2 = f"Why: {_join(reasons)}."
        elif analysis.get("model_only"):
            extra = "the sender passed the security checks and " if _sender_checks_passed(analysis) else ""
            line2 = f"Why: its wording is similar to scam emails, but {extra}nothing else looks wrong."
        else:
            line2 = "Why: the app could not tell either way, so a person should decide."
        return {"line1": line1, "line2": line2}

    if label == "phishing":
        return {"line1": "This looks like a scam. Do not click links or reply.",
                "line2": f"Why: {_join(reasons or [WORDING_ONLY[1]])}."}
    if label == "spam":
        return {"line1": "This looks like junk or advertising.",
                "line2": f"Why: {_join(reasons)}." if reasons
                else "Why: it reads like a mass-mailed promotion, and nothing suggests a scam."}
    return {"line1": "This looks like a normal email.", "line2": f"Why: {_good_signs(analysis)}."}
