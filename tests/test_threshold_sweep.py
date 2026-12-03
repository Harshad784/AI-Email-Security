import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from evaluate_pipeline import analyze_file  # noqa: E402
from threshold_sweep import best_rows, outcomes, sweep  # noqa: E402

from app.models.classifier import review_decision  # noqa: E402
from tests.helpers import SAMPLES  # noqa: E402


def _rec(p_legit, p_phish, p_spam, score=0):
    return {"p_legitimate": p_legit, "p_phishing": p_phish, "p_spam": p_spam, "score": score, "body_chars": 100}


def test_review_decision_cases():
    t = (3.0, 0.10, 0.05)
    sure_legit = review_decision({"legitimate": 0.95, "phishing": 0.02, "spam": 0.03}, 0, t)
    assert sure_legit["label"] == "legitimate" and not sure_legit["uncertain"]

    watchful = review_decision({"legitimate": 0.90, "phishing": 0.07, "spam": 0.03}, 0, t)
    assert watchful["uncertain"] and watchful["reasons"] == ["legit_with_phishing_probability"]

    spam_with_hint = review_decision({"legitimate": 0.05, "phishing": 0.12, "spam": 0.83}, 0, t)
    assert spam_with_hint["reasons"] == ["spam_with_phishing_probability"]

    wording_only = review_decision({"legitimate": 0.03, "phishing": 0.95, "spam": 0.02}, 0, t)
    assert wording_only["model_only"] and wording_only["uncertain"]

    corroborated = review_decision({"legitimate": 0.03, "phishing": 0.95, "spam": 0.02}, 5, t)
    assert corroborated["label"] == "phishing" and not corroborated["uncertain"]

    rules_override = review_decision({"legitimate": 0.95, "phishing": 0.02, "spam": 0.03}, 9, t)
    assert rules_override["disagreement"] and "rules_disagree" in rules_override["reasons"]

    unsure = review_decision({"legitimate": 0.45, "phishing": 0.30, "spam": 0.25}, 0, t)
    assert "low_confidence" in unsure["reasons"]


def test_review_decision_uses_environment_thresholds_by_default():
    import os
    from unittest import mock

    probs = {"legitimate": 0.90, "phishing": 0.07, "spam": 0.03}
    assert review_decision(probs, 0)["uncertain"]  # default legit threshold 0.05
    with mock.patch.dict(os.environ, {"REVIEW_LEGIT_P_PHISHING": "0.2"}):
        assert not review_decision(probs, 0)["uncertain"]


def _sets():
    phishing = [_rec(0.03, 0.95, 0.02, score=4)] * 100 + [_rec(0.90, 0.08, 0.02)] * 50
    legitimate = [_rec(0.95, 0.02, 0.03)] * 100 + [_rec(0.90, 0.07, 0.03)] * 50
    return phishing, legitimate


def test_outcome_shares_depend_on_the_threshold():
    phishing, legitimate = _sets()
    strict = outcomes(phishing, (3.0, 0.10, 0.05))
    loose = outcomes(phishing, (3.0, 0.10, 0.10))
    assert round(strict["phishing"], 4) == round(100 / 150, 4) and strict["legitimate"] == 0.0
    assert round(strict["review"], 4) == round(50 / 150, 4)
    assert round(loose["legitimate"], 4) == round(50 / 150, 4)  # the 0.08 cases slip through
    assert round(outcomes(legitimate, (3.0, 0.10, 0.05))["review"], 4) == round(50 / 150, 4)
    assert outcomes(legitimate, (3.0, 0.10, 0.10))["review"] == 0.0


def test_sweep_shows_the_trade_off_and_best_rows_respects_limits():
    phishing, legitimate = _sets()
    rows = sweep(phishing, legitimate)
    assert len(rows) == 5 * 3 * 3
    at = {(r["legit_threshold"], r["spam_threshold"], r["rule_threshold"]): r for r in rows}
    strict, loose = at[(0.05, 0.1, 3)], at[(0.1, 0.1, 3)]
    assert strict["phishing_missed"] == 0.0 and strict["legit_review"] > 0.3
    assert loose["phishing_missed"] > 0.3 and loose["legit_review"] == 0.0

    # tight limit on legitimate review load keeps only the loose settings, fewest misses first
    good = best_rows(rows, max_legit_review=0.05, max_false_alarm=0.02)
    assert good and all(r["legit_review"] <= 0.05 for r in good)
    assert [r["phishing_missed"] for r in good] == sorted(r["phishing_missed"] for r in good)
    assert best_rows(rows, max_legit_review=-1.0, max_false_alarm=0.0) == []


def test_saved_scores_contain_the_numbers_the_sweep_needs():
    record = analyze_file(SAMPLES / "phish_credential.eml")
    assert {"p_legitimate", "p_phishing", "p_spam", "score", "body_chars"} <= set(record)
    assert abs(record["p_legitimate"] + record["p_phishing"] + record["p_spam"] - 1.0) < 0.01
