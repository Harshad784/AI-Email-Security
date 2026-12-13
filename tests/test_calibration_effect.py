from app.calibration_effect import OUTCOMES, summarize_effect, verdict_key


def _a(label="legitimate", uncertain=False):
    return {"label": label, "uncertain": uncertain}


def test_verdict_keys_match_the_inbox_badges():
    assert verdict_key(_a("phishing")) == "phishing"
    assert verdict_key(_a("spam")) == "spam"
    assert verdict_key(_a("legitimate")) == "legitimate"
    assert verdict_key(_a("phishing", uncertain=True)) == "review"  # uncertain never shows the raw label
    assert verdict_key({}) == "legitimate"


def _row(i, before, after):
    return {"id": f"m{i}", "subject": f"Subject {i}", "from": "a@example.com", "before": before, "after": after}


def test_counts_before_and_after_and_the_emails_that_changed():
    rows = [
        _row(1, _a("spam"), _a("legitimate")),                    # spam -> normal
        _row(2, _a("legitimate", True), _a("legitimate")),        # needs review -> normal
        _row(3, _a("phishing"), _a("phishing")),                  # unchanged
        _row(4, _a("legitimate"), _a("legitimate")),              # unchanged
    ]
    summary = summarize_effect(rows)
    assert summary["emails"] == 4 and tuple(summary["before"]) == OUTCOMES
    assert summary["before"] == {"phishing": 1, "review": 1, "spam": 1, "legitimate": 1}
    assert summary["after"] == {"phishing": 1, "review": 0, "spam": 0, "legitimate": 3}
    assert summary["changed_count"] == 2
    assert [(c["id"], c["before"], c["after"]) for c in summary["changed"]] == [("m1", "spam", "legitimate"), ("m2", "review", "legitimate")]


def test_long_lists_of_changes_are_capped_but_still_counted():
    rows = [_row(i, _a("spam"), _a("legitimate")) for i in range(40)]
    summary = summarize_effect(rows, max_changed=5)
    assert summary["changed_count"] == 40 and len(summary["changed"]) == 5


def test_no_emails_gives_empty_counts():
    summary = summarize_effect([])
    assert summary["emails"] == 0 and summary["changed_count"] == 0 and sum(summary["after"].values()) == 0
