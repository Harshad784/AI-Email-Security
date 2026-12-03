"""Evaluation metrics shared by the training and evaluation scripts."""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

from app.models.baseline import LABELS


def evaluate(y_true: list[str], y_pred: list[str], y_proba: np.ndarray | None = None) -> dict:
    labels = list(LABELS)
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    per_class = {
        label: {
            "precision": round(float(precision[i]), 4),
            "recall": round(float(recall[i]), 4),
            "f1": round(float(f1[i]), 4),
            "support": int(support[i]),
        }
        for i, label in enumerate(labels)
    }
    present = [i for i in range(len(labels)) if support[i] > 0]
    macro_f1 = float(np.mean([f1[i] for i in present])) if present else 0.0
    accuracy = float(np.mean([t == p for t, p in zip(y_true, y_pred, strict=True)])) if y_true else 0.0

    legit_total = int(support[labels.index("legitimate")])
    legit_wrong = sum(
        1 for t, p in zip(y_true, y_pred, strict=True) if t == "legitimate" and p != "legitimate"
    )

    pr_auc: dict[str, float] = {}
    if y_proba is not None:
        truth = np.array(y_true)
        for i, label in enumerate(labels):
            positives = int((truth == label).sum())
            if 0 < positives < len(truth):  # needs both classes present
                pr_auc[label] = round(float(average_precision_score(truth == label, y_proba[:, i])), 4)

    return {
        "n": len(y_true),
        "accuracy": round(accuracy, 4),
        "macro_f1": round(macro_f1, 4),
        "per_class": per_class,
        "false_positive_rate_on_legitimate": (
            round(legit_wrong / legit_total, 4) if legit_total else None
        ),
        "pr_auc": pr_auc,
        "confusion_matrix": {
            "labels": labels,
            "rows_are_true_cols_are_predicted": confusion_matrix(
                y_true, y_pred, labels=labels
            ).tolist(),
        },
    }
