"""Chooses between the trained baseline and the rule-based placeholder.

Trained model present  -> the model decides the label; rule signals stay as evidence.
No trained model       -> the placeholder rules decide (Week 1 behaviour).

Set MODEL_PATH to a joblib artifact. "disabled" (or empty) forces the placeholder.
Set CALIBRATION_PATH to a calibration file (scripts/calibrate_model.py) to correct the model's scores
for this deployment's own mail. The model version then shows a "+cal" suffix.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

import numpy as np

from app.models import placeholder
from app.models.baseline import LABELS, TrainedModel, load_model, make_text
from app.models.calibration import load_calibrator
from app.parsing.message import Message

logger = logging.getLogger(__name__)

DEFAULT_MODEL_PATH = "artifacts/baseline.joblib"
MODEL_UNCERTAIN_BELOW = 0.6  # top probability under this goes to human review
STRONG_RULE_SCORE = 8  # rules this confident disagreeing with the model also go to review
# The model is trained on old data, so wording alone must not produce a confident phishing verdict.
# A phishing call needs at least this much corroboration from the sender, link or language rules.
MIN_RULE_SCORE_FOR_PHISHING = 3

# Escalation to human review. Tuned on Phishing Pot recall AND on legitimate mail: raising these
# thresholds lowers the review load on legitimate mail, lowering them catches more phishing.
# Override with environment variables while tuning (see scripts/evaluate_pipeline.py).
DEFAULT_REVIEW_RULE_SCORE = 3  # rule evidence this strong sends a non-phishing verdict to review
DEFAULT_REVIEW_SPAM_P_PHISHING = 0.10  # a "spam" verdict with at least this phishing probability
DEFAULT_REVIEW_LEGIT_P_PHISHING = 0.05  # a "legitimate" verdict with at least this probability

_cache: dict[tuple[str, str], TrainedModel | None] = {}


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def review_thresholds() -> tuple[float, float, float]:
    return (
        _env_number("REVIEW_RULE_SCORE", DEFAULT_REVIEW_RULE_SCORE),
        _env_number("REVIEW_SPAM_P_PHISHING", DEFAULT_REVIEW_SPAM_P_PHISHING),
        _env_number("REVIEW_LEGIT_P_PHISHING", DEFAULT_REVIEW_LEGIT_P_PHISHING),
    )


def reset_model_cache() -> None:
    _cache.clear()


def get_model() -> TrainedModel | None:
    path = os.environ.get("MODEL_PATH", DEFAULT_MODEL_PATH).strip()
    if path.lower() in {"", "disabled", "none"}:
        return None
    calibration_path = os.environ.get("CALIBRATION_PATH", "").strip()
    key = (path, calibration_path)
    if key not in _cache:
        model = None
        if Path(path).is_file():
            try:
                model = load_model(path)
            except Exception:
                logger.exception("Could not load model from %s; using placeholder rules", path)
        if model is not None and calibration_path and Path(calibration_path).is_file():
            try:
                model.calibrator = load_calibrator(calibration_path)
            except Exception:
                logger.exception("Could not load calibration from %s; using the model as trained", calibration_path)
        _cache[key] = model
    return _cache[key]


def _version(model) -> str:
    return getattr(model, "display_version", model.version)


def model_version() -> str:
    model = get_model()
    return _version(model) if model else placeholder.MODEL_VERSION


def review_decision(
    probabilities: dict[str, float],
    rule_score: float,
    thresholds: tuple[float, float, float] | None = None,
) -> dict:
    """Decide the label and whether a human should review it. A pure function, so the thresholds can be
    swept offline on saved scores (scripts/threshold_sweep.py) with exactly the logic the app uses."""
    rule_threshold, spam_threshold, legit_threshold = thresholds or review_thresholds()
    label = max(LABELS, key=lambda name: probabilities[name])

    disagreement = rule_score >= STRONG_RULE_SCORE and label != "phishing"
    model_only = label == "phishing" and rule_score < MIN_RULE_SCORE_FOR_PHISHING

    reasons: list[str] = []
    if probabilities[label] < MODEL_UNCERTAIN_BELOW:
        reasons.append("low_confidence")
    if disagreement:
        reasons.append("rules_disagree")
    if model_only:
        reasons.append("model_only")
    if label != "phishing":
        if not disagreement and rule_score >= rule_threshold:
            reasons.append("rules_suspicious")
        if label == "spam" and probabilities["phishing"] >= spam_threshold:
            reasons.append("spam_with_phishing_probability")
        if label == "legitimate" and probabilities["phishing"] >= legit_threshold:
            reasons.append("legit_with_phishing_probability")
    return {
        "label": label,
        "uncertain": bool(reasons),
        "reasons": reasons,
        "disagreement": disagreement,
        "model_only": model_only,
    }


def classify(signals: dict, message: Message | None = None, user_calibrator=None) -> dict:
    rules = placeholder.classify(signals)
    model = get_model()
    if model is None or message is None:
        return rules

    text = make_text(message.subject, message.body_text)
    probabilities = model.predict_proba_dict(text)
    raw_probabilities = dict(probabilities)  # before any per-user correction (needed to fit one)
    version = _version(model)
    if user_calibrator is not None:
        row = np.array([[probabilities[name] for name in LABELS]])
        corrected = user_calibrator.apply(row)[0]
        probabilities = {name: float(p) for name, p in zip(LABELS, corrected, strict=True)}
        version += "+" + (getattr(user_calibrator, "meta", None) or {}).get("source", "user")
    decision = review_decision(probabilities, rules["score"])
    label = decision["label"]

    return {
        "label": label,
        "probabilities": {name: round(p, 4) for name, p in probabilities.items()},
        "uncertain": decision["uncertain"],
        "model_version": version,
        "raw_probabilities": raw_probabilities,
        "score": rules["score"],
        "top_signals": rules["top_signals"],
        "model_terms": model.explain(text, label),
        "disagreement": decision["disagreement"],
        "model_only": decision["model_only"],
        "review_reasons": decision["reasons"],
    }
