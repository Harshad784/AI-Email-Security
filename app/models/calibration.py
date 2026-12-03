"""Recalibrate a trained model's probabilities for a new source of mail.

A model trained elsewhere often ranks a new source's emails sensibly but places every score in the
wrong spot (for example, most legitimate mail comes out as "spam"). A small correction fitted on a few
labeled emails from the new source can repair much of that.

method "bias"  adds one number per class to the log-probabilities. Three parameters, stable with few
               examples. It is fitted only on the classes present in the sample, so a class that is
               absent (for instance phishing) gets no correction and is not suppressed. Default.
method "full"  fits a 3x3 logistic layer. More flexible, but it drops any class absent from the sample.

Saved files are pickles. Only load files you created yourself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from scipy.optimize import minimize
from sklearn.linear_model import LogisticRegression

from app.models.baseline import LABELS

EPS = 1e-6
METHODS = ("bias", "full")


def _log(proba: np.ndarray) -> np.ndarray:
    return np.log(np.clip(proba, EPS, 1.0))


def _softmax(z: np.ndarray) -> np.ndarray:
    z = z - z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


@dataclass
class Calibrator:
    method: str
    bias: list[float] | None = None
    estimator: object | None = None  # fitted LogisticRegression for method "full"
    meta: dict = field(default_factory=dict)

    def apply(self, proba: np.ndarray) -> np.ndarray:
        """Probabilities (columns in LABELS order) in, calibrated probabilities out."""
        proba = np.atleast_2d(np.asarray(proba, dtype=float))
        if self.method == "bias":
            return _softmax(_log(proba) + np.asarray(self.bias, dtype=float))
        out = np.zeros((len(proba), len(LABELS)))
        calibrated = self.estimator.predict_proba(_log(proba))
        for column, name in enumerate(self.estimator.classes_):
            out[:, LABELS.index(name)] = calibrated[:, column]
        return out


def fit_calibrator(
    proba: np.ndarray,
    labels: list[str],
    *,
    method: str = "bias",
    seed: int = 42,
    l2: float = 1e-3,
    meta: dict | None = None,
) -> Calibrator:
    if method not in METHODS:
        raise ValueError(f"method must be one of {METHODS}")
    unknown = set(labels) - set(LABELS)
    if unknown:
        raise ValueError(f"Unknown labels: {sorted(unknown)}")
    proba = np.asarray(proba, dtype=float)
    if len(labels) != len(proba):
        raise ValueError("One label is needed per row of probabilities")
    info = dict(meta or {})
    info.update(n_examples=len(labels), class_counts={c: labels.count(c) for c in set(labels)})

    if method == "full":
        if len(set(labels)) < 2:
            raise ValueError("The full method needs at least two classes in the sample")
        estimator = LogisticRegression(max_iter=1000, random_state=seed)
        estimator.fit(_log(proba), np.array(labels))
        return Calibrator("full", estimator=estimator, meta=info)

    logp = _log(proba)
    y = np.array([LABELS.index(label) for label in labels])
    # Fit on the classes that appear in the sample only. A class with no examples would otherwise be
    # pushed towards zero probability, because the data never shows it.
    present = sorted(set(int(v) for v in y))
    bias = np.zeros(len(LABELS))
    if len(present) >= 2:
        column = {cls: i for i, cls in enumerate(present)}
        sub_logp = logp[:, present]
        sub_y = np.array([column[int(v)] for v in y])
        onehot = np.eye(len(present))[sub_y]
        n = len(sub_y)

        def objective(b: np.ndarray):
            p = _softmax(sub_logp + b)
            loss = -np.log(np.clip(p[np.arange(n), sub_y], 1e-12, 1.0)).mean() + l2 * float(b @ b)
            gradient = (p - onehot).mean(axis=0) + 2 * l2 * b
            return loss, gradient

        result = minimize(objective, np.zeros(len(present)), jac=True, method="L-BFGS-B")
        for cls, value in zip(present, result.x, strict=True):
            bias[cls] = float(value)
    info["bias"] = dict(zip(LABELS, (round(float(v), 4) for v in bias), strict=True))
    return Calibrator("bias", bias=[float(v) for v in bias], meta=info)


def save_calibrator(calibrator: Calibrator, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(calibrator, path)


def load_calibrator(path: str | Path) -> Calibrator:
    calibrator = joblib.load(path)
    if not isinstance(calibrator, Calibrator):
        raise ValueError("File is not a Calibrator artifact")
    return calibrator
