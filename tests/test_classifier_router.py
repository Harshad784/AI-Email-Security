import os
import tempfile
from pathlib import Path
from unittest import mock

from app.features import extract_signals
from app.models import classifier
from app.models.baseline import save_model, train_model
from app.pipeline import analyze_message
from tests.helpers import load
from tests.synthetic import make_corpus


class FakeModel:
    version = "fake-1.0"

    def predict_proba_dict(self, text):
        return {"legitimate": 0.95, "phishing": 0.03, "spam": 0.02}

    def explain(self, text, label, n=8):
        return []


def test_placeholder_is_used_when_model_disabled():
    classifier.reset_model_cache()
    result = analyze_message(load("ham_meeting.eml"))
    assert result["model_version"].startswith("placeholder")
    assert result["model_terms"] == [] and result["disagreement"] is False


def test_placeholder_is_used_when_model_file_is_missing():
    with mock.patch.dict(os.environ, {"MODEL_PATH": "/no/such/model.joblib"}):
        classifier.reset_model_cache()
        result = analyze_message(load("ham_meeting.eml"))
    classifier.reset_model_cache()
    assert result["model_version"].startswith("placeholder")


def test_trained_model_is_used_when_configured():
    texts, labels = make_corpus()
    model = train_model(texts, labels, min_df=1)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "baseline.joblib"
        save_model(model, path)
        with mock.patch.dict(os.environ, {"MODEL_PATH": str(path)}):
            classifier.reset_model_cache()
            result = analyze_message(load("phish_credential.eml"))
            version = classifier.model_version()
        classifier.reset_model_cache()
    assert result["model_version"] == model.version == version
    assert set(result["probabilities"]) == {"legitimate", "phishing", "spam"}
    assert "summary" in result and "links" in result and "sender" in result
    assert result["top_signals"], "rule signals stay visible as evidence"


def test_strong_rule_signals_disagreeing_with_model_go_to_review():
    message = load("phish_credential.eml")
    signals = extract_signals(message)
    with mock.patch.object(classifier, "get_model", return_value=FakeModel()):
        result = classifier.classify(signals, message)
    assert result["label"] == "legitimate"  # the model decides the label
    assert result["disagreement"] is True
    assert result["uncertain"] is True  # but the disagreement sends it to a reviewer


def test_low_model_confidence_is_marked_uncertain():
    class Unsure(FakeModel):
        def predict_proba_dict(self, text):
            return {"legitimate": 0.4, "phishing": 0.35, "spam": 0.25}

    message = load("ham_meeting.eml")
    with mock.patch.object(classifier, "get_model", return_value=Unsure()):
        result = classifier.classify(extract_signals(message), message)
    assert result["uncertain"] is True and result["disagreement"] is False


class ConfidentPhishing(FakeModel):
    def predict_proba_dict(self, text):
        return {"legitimate": 0.03, "phishing": 0.94, "spam": 0.03}


def test_phishing_by_wording_alone_goes_to_review():
    # A real notification with no suspicious sender, links or language rules must not be
    # called "Likely phishing" just because the model scored its wording highly.
    message = load("ham_meeting.eml")
    with mock.patch.object(classifier, "get_model", return_value=ConfidentPhishing()):
        result = classifier.classify(extract_signals(message), message)
    assert result["label"] == "phishing" and result["uncertain"] is True
    assert result["model_only"] is True
    assert "nothing about the sender or links looks suspicious" in analyze_summary(result)


def test_phishing_with_corroborating_rules_stays_confident():
    message = load("phish_credential.eml")
    with mock.patch.object(classifier, "get_model", return_value=ConfidentPhishing()):
        result = classifier.classify(extract_signals(message), message)
    assert result["label"] == "phishing" and result["uncertain"] is False
    assert result["model_only"] is False


def analyze_summary(result):
    from app.pipeline import build_summary

    return build_summary(result)


class FixedModel(FakeModel):
    def __init__(self, probs):
        self.probs = probs

    def predict_proba_dict(self, text):
        return self.probs


def _classify_with(model, name):
    message = load(name)
    with mock.patch.object(classifier, "get_model", return_value=model):
        return classifier.classify(extract_signals(message), message)


def test_spam_verdict_with_phishing_probability_goes_to_review():
    result = _classify_with(FixedModel({"legitimate": 0.05, "phishing": 0.25, "spam": 0.70}), "ham_meeting.eml")
    assert result["label"] == "spam" and result["uncertain"] is True
    assert result["review_reasons"] == ["spam_with_phishing_probability"]
    assert "resembles phishing" in analyze_summary(result)


def test_plain_spam_stays_a_confident_spam_verdict():
    result = _classify_with(FixedModel({"legitimate": 0.05, "phishing": 0.03, "spam": 0.92}), "ham_meeting.eml")
    assert result["label"] == "spam" and result["uncertain"] is False and result["review_reasons"] == []


def test_legitimate_verdict_with_some_phishing_probability_goes_to_review():
    result = _classify_with(FixedModel({"legitimate": 0.88, "phishing": 0.09, "spam": 0.03}), "ham_meeting.eml")
    assert result["uncertain"] is True and result["review_reasons"] == ["legit_with_phishing_probability"]


def test_clean_legitimate_mail_is_not_escalated():
    result = _classify_with(FixedModel({"legitimate": 0.96, "phishing": 0.02, "spam": 0.02}), "ham_meeting.eml")
    assert result["uncertain"] is False and result["review_reasons"] == []


def test_suspicious_rules_send_a_non_phishing_verdict_to_review():
    # the phishing sample scores well above 3 on the rules; the model calls it spam, confidently
    result = _classify_with(FixedModel({"legitimate": 0.02, "phishing": 0.03, "spam": 0.95}), "phish_credential.eml")
    assert result["label"] == "spam" and result["uncertain"] is True
    assert {"rules_disagree"} <= set(result["review_reasons"]) or "rules_suspicious" in result["review_reasons"]


def test_thresholds_can_be_overridden_from_the_environment():
    probs = {"legitimate": 0.05, "phishing": 0.25, "spam": 0.70}
    with mock.patch.dict(os.environ, {"REVIEW_SPAM_P_PHISHING": "0.5"}):
        result = _classify_with(FixedModel(probs), "ham_meeting.eml")
    assert result["uncertain"] is False
    with mock.patch.dict(os.environ, {"REVIEW_SPAM_P_PHISHING": "not-a-number"}):
        assert classifier.review_thresholds()[1] == classifier.DEFAULT_REVIEW_SPAM_P_PHISHING


def test_phishing_verdicts_are_not_double_flagged():
    result = _classify_with(FixedModel({"legitimate": 0.02, "phishing": 0.96, "spam": 0.02}), "phish_credential.eml")
    assert result["label"] == "phishing" and result["uncertain"] is False and result["review_reasons"] == []
