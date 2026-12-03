import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from evaluate_pipeline import analyze_file, outcome, summarize  # noqa: E402

from tests.helpers import SAMPLES  # noqa: E402


def _folder(tmp):
    folder = Path(tmp)
    (folder / "sub").mkdir()
    for name, target in (
        ("phish_credential.eml", "a.eml"),
        ("phish_credential.eml", "sub/b.eml"),
        ("ham_meeting.eml", "c.eml"),  # a "miss" when the folder is meant to hold phishing only
    ):
        (folder / target).write_bytes((SAMPLES / name).read_bytes())
    (folder / "broken.eml").write_bytes(b"")
    return folder


def test_outcomes_for_a_phishing_folder():
    with tempfile.TemporaryDirectory() as tmp:
        files = sorted(_folder(tmp).rglob("*.eml"))
        results = [analyze_file(p) for p in files]
    unreadable = sum(1 for r in results if r is None)
    records = [r for r in results if r is not None]
    report = summarize(records, unreadable)
    assert report["n"] == 3 and report["unreadable_files"] == 1
    assert report["outcomes"]["phishing_confident"]["count"] == 2
    assert report["outcomes"]["legitimate"]["count"] == 1
    assert report["caught_or_sent_to_review"] == round(2 / 3, 4)
    assert report["dangerous_misses_called_legitimate"] == round(1 / 3, 4)
    assert report["rules_alone_corroborate_phishing"] == 2
    flags = dict(report["most_common_rule_flags"])
    assert flags["sender:spf_fail"] == 2 and flags["link:ip_host"] == 2


def test_outcome_categories():
    base = {"label": "legitimate", "uncertain": False}
    assert outcome(base) == "legitimate"
    assert outcome({"label": "spam", "uncertain": False}) == "spam"
    assert outcome({"label": "phishing", "uncertain": False}) == "phishing_confident"
    assert outcome({"label": "legitimate", "uncertain": True}) == "needs_review"


def test_threshold_sweep_counts_spam_and_legitimate_with_phishing_probability():
    def rec(label, p, uncertain=False, body=100):
        return {"label": label, "uncertain": uncertain, "p_phishing": p, "p_spam": 0.0,
                "score": 0, "flags": [], "body_chars": body, "file": "x", "subject": "",
                "sender_domain": ""}

    records = [rec("spam", 0.08), rec("spam", 0.4), rec("spam", 0.01),
               rec("legitimate", 0.12), rec("legitimate", 0.0, body=5)]
    report = summarize(records)
    spam = report["spam_verdicts_that_would_go_to_review_at_phishing_probability"]
    assert spam["0.05"] == 2 and spam["0.1"] == 1 and spam["0.3"] == 1 and spam["0.5"] == 0
    legit = report["legitimate_verdicts_that_would_go_to_review_at_phishing_probability"]
    assert legit["0.1"] == 1 and legit["0.2"] == 0
    assert report["near_empty_bodies"] == 1
    assert report["outcomes_for_near_empty_bodies"] == {"legitimate": 1}


def test_empty_input_does_not_crash():
    report = summarize([])
    assert report["n"] == 0 and report["caught_or_sent_to_review"] == 0.0


def test_legitimate_folder_view_reports_false_alarms():
    def rec(label, uncertain=False):
        return {"label": label, "uncertain": uncertain, "p_phishing": 0.0, "p_spam": 0.0,
                "score": 0, "flags": [], "body_chars": 100, "file": "x", "subject": "",
                "sender_domain": "", "reasons": ["low_confidence"] if uncertain else []}

    records = [rec("legitimate"), rec("legitimate"), rec("legitimate", uncertain=True),
               rec("spam"), rec("phishing")]
    report = summarize(records, expect="legitimate")
    view = report["false_alarm_view_for_legitimate_mail"]
    assert view == {"confident_false_alarms": 0.4, "extra_review_load": 0.2, "correctly_legitimate": 0.4}
    assert report["review_reasons"] == {"low_confidence": 1}
    assert summarize(records)["false_alarm_view_for_legitimate_mail"] is None


def test_files_without_an_extension_can_be_read():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "00001.7c53336b37003a9286aba55d2945844c"  # SpamAssassin style name
        path.write_bytes((SAMPLES / "ham_meeting.eml").read_bytes())
        record = analyze_file(path)
    assert record is not None and outcome(record) == "legitimate"
