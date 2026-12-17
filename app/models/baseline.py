"""TF-IDF + logistic regression baseline: cheap, reproducible, and explainable.

The saved file is a joblib (pickle) artifact. Only load artifacts you trained yourself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

LABELS = ("legitimate", "phishing", "spam")  # alphabetical, the order scikit-learn uses
BASELINE_VERSION = "baseline-0.1.0"
MAX_TEXT_CHARS = 20_000  # bounds work per email


def make_text(subject: str, body: str) -> str:
    return f"{subject}\n{body}"[:MAX_TEXT_CHARS]


def build_pipeline(seed: int = 42, min_df: int = 3, max_features: int = 100_000) -> Pipeline:
    return Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    min_df=min_df,
                    max_features=max_features,
                    sublinear_tf=True,
                    dtype=np.float64,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    solver="lbfgs",
                    max_iter=1000,
                    class_weight="balanced",  # phishing is a small share of the training data
                    random_state=seed,
                ),
            ),
        ]
    )


@dataclass
class TrainedModel:
    pipeline: Pipeline
    version: str
    seed: int
    meta: dict = field(default_factory=dict)
    calibrator: object | None = None  # optional app.models.calibration.Calibrator

    @property
    def display_version(self) -> str:
        return f"{self.version}+cal" if self.calibrator is not None else self.version

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        """Probabilities as an array with columns in LABELS order (calibrated if a calibrator is set)."""
        raw = self.pipeline.predict_proba(texts)
        classes = list(self.pipeline.named_steps["clf"].classes_)
        out = np.zeros((len(texts), len(LABELS)))
        for i, label in enumerate(LABELS):
            if label in classes:
                out[:, i] = raw[:, classes.index(label)]
        if self.calibrator is not None:
            out = self.calibrator.apply(out)
        return out

    def predict_proba_dict(self, text: str) -> dict[str, float]:
        row = self.predict_proba([text])[0]
        return {label: float(p) for label, p in zip(LABELS, row, strict=True)}

    def predict_labels(self, texts: list[str]) -> list[str]:
        return [LABELS[i] for i in self.predict_proba(texts).argmax(axis=1)]

    def explain(self, text: str, label: str, n: int = 8) -> list[dict]:
        """Terms that pushed the email towards `label` (tf-idf value x coefficient)."""
        vectorizer = self.pipeline.named_steps["tfidf"]
        clf = self.pipeline.named_steps["clf"]
        classes = list(clf.classes_)
        if label not in classes:
            return []
        if clf.coef_.shape[0] == 1:  # binary model: one coefficient row for classes_[1]
            coef = clf.coef_[0] if classes.index(label) == 1 else -clf.coef_[0]
        else:
            coef = clf.coef_[classes.index(label)]
        x = vectorizer.transform([text]).tocoo()
        contributions = x.data * coef[x.col]
        names = vectorizer.get_feature_names_out()
        order = np.argsort(-contributions)[:n]
        return [
            {"term": str(names[x.col[i]]), "weight": round(float(contributions[i]), 4)}
            for i in order
            if contributions[i] > 0
        ]


def train_model(
    texts: list[str],
    labels: list[str],
    *,
    seed: int = 42,
    min_df: int = 3,
    max_features: int = 100_000,
    meta: dict | None = None,
    sample_weight: list[float] | None = None,
    version: str | None = None,
) -> TrainedModel:
    unknown = set(labels) - set(LABELS)
    if unknown:
        raise ValueError(f"Unknown labels: {sorted(unknown)}")
    if len(set(labels)) < 2:
        raise ValueError("Need at least two classes to train")
    if sample_weight is not None and len(sample_weight) != len(texts):
        raise ValueError("sample_weight must have one value per text")
    pipeline = build_pipeline(seed=seed, min_df=min_df, max_features=max_features)
    if sample_weight is None:
        pipeline.fit(texts, labels)
    else:
        pipeline.fit(texts, labels, clf__sample_weight=sample_weight)
    return TrainedModel(pipeline=pipeline, version=version or BASELINE_VERSION, seed=seed, meta=meta or {})


def save_model(model: TrainedModel, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)


def load_model(path: str | Path) -> TrainedModel:
    model = joblib.load(path)
    if not isinstance(model, TrainedModel):
        raise ValueError("File is not a TrainedModel artifact")
    return model
