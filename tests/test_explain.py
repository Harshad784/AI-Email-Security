import re

from app.explain import explain, reasons_in_plain_words
from app.pipeline import analyze_message
from tests.helpers import load

JARGON = re.compile(r"\b(spf|dkim|dmarc|href|tld|subdomain|punycode|probab|model|phishing|score|flag|header)\w*", re.I)


def _lines(analysis):
    result = explain(analysis)
    assert set(result) == {"line1", "line2"}
    return result["line1"], result["line2"]


def _plain(analysis):
    for line in _lines(analysis):
        assert not JARGON.search(line), line
        assert 10 < len(line) <= 160, line
        assert line.endswith("."), line


def test_a_scam_gets_a_warning_and_the_most_important_reasons_first():
    analysis = {"label": "phishing", "uncertain": False,
                "links": [{"flags": ["href_mismatch", "insecure_http"]}],
                "sender": {"flags": ["spf_fail", "dmarc_fail", "reply_to_mismatch"]},
                "language": {"flags": ["urgency", "credential_request", "generic_greeting"]}}
    line1, line2 = _lines(analysis)
    assert line1.startswith("This looks like a scam") and "Do not click" in line1
    assert line2 == ("Why: a link says it goes to one website but really goes to another and "
                     "it asks for your password or personal details.")
    _plain(analysis)


def test_failed_sender_checks_are_one_reason_not_three():
    reasons = reasons_in_plain_words({"sender": {"flags": ["spf_fail", "dkim_fail", "dmarc_fail"]}})
    assert reasons == ["the sender failed the security checks that prove who sent it"]


def test_a_normal_email_says_why_it_looks_fine():
    checked = {"label": "legitimate", "uncertain": False, "links": [{"flags": []}],
               "sender": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "flags": []}, "language": {"flags": []}}
    assert _lines(checked)[0] == "This looks like a normal email."
    assert "passed the security checks" in _lines(checked)[1] and "links look normal" in _lines(checked)[1]
    unchecked = {"label": "legitimate", "uncertain": False, "links": [], "sender": {}, "language": {"flags": []}}
    assert "nothing suspicious was found" in _lines(unchecked)[1]
    _plain(checked), _plain(unchecked)


def test_spam_is_called_junk_not_a_scam():
    plain = {"label": "spam", "uncertain": False, "links": [], "sender": {}, "language": {"flags": []}}
    assert _lines(plain)[0] == "This looks like junk or advertising." and "promotion" in _lines(plain)[1]
    shouty = {**plain, "language": {"flags": ["excessive_caps", "excessive_punctuation"]}}
    assert "capital letters" in _lines(shouty)[1] and "exclamation marks" in _lines(shouty)[1]
    _plain(plain), _plain(shouty)


def test_an_unsure_result_asks_a_person_to_look_and_never_shows_a_guess_as_fact():
    wording_only = {"label": "phishing", "uncertain": True, "model_only": True, "links": [],
                    "sender": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "flags": []}, "language": {"flags": []}}
    line1, line2 = _lines(wording_only)
    assert line1.startswith("Not sure about this one") and "scam" not in line1
    assert "wording is similar to scam emails" in line2 and "passed the security checks" in line2
    bare = {"label": "legitimate", "uncertain": True, "links": [], "sender": {}, "language": {"flags": []}}
    assert "could not tell either way" in _lines(bare)[1]
    with_reasons = {**bare, "language": {"flags": ["urgency"]}}
    assert _lines(with_reasons)[1] == "Why: it pushes you to act quickly."
    _plain(wording_only), _plain(bare), _plain(with_reasons)


def test_a_wording_only_scam_verdict_still_explains_itself():
    analysis = {"label": "phishing", "uncertain": False, "links": [], "sender": {}, "language": {"flags": []}}
    assert _lines(analysis)[1] == "Why: its wording is similar to known scam emails."


def test_every_analysis_carries_a_two_line_explanation():
    for name, opening in (("phish_credential.eml", "This looks like a scam"), ("ham_meeting.eml", "This looks like a normal email")):
        result = analyze_message(load(name))
        assert result["explanation"]["line1"].startswith(opening), name
        for line in result["explanation"].values():
            assert not JARGON.search(line) and line.endswith("."), line


def test_explanations_are_never_empty_or_missing_data_safe():
    for odd in ({}, {"label": None}, {"label": "spam", "links": None, "sender": None, "language": None}):
        line1, line2 = _lines(odd)
        assert line1 and line2
