import tempfile
from pathlib import Path

from app.models.baseline import LABELS, load_model, save_model, train_model
from app.models.evaluation import evaluate
from tests.synthetic import make_corpus


def _train(seed=42):
    texts, labels = make_corpus()
    return texts, labels, train_model(texts, labels, seed=seed, min_df=1)


def test_probabilities_have_three_columns_and_sum_to_one():
    texts, _, model = _train()
    proba = model.predict_proba(texts[:5])
    assert proba.shape == (5, len(LABELS))
    assert all(abs(row.sum() - 1.0) < 1e-6 for row in proba)


def test_model_separates_the_three_classes():
    texts, labels, model = _train()
    assert model.predict_labels(["verify your account password immediately"]) == ["phishing"]
    assert model.predict_labels(["huge sale free gift order today"]) == ["spam"]
    assert model.predict_labels(["meeting agenda for tomorrow review the notes"]) == ["legitimate"]
    accuracy = sum(p == t for p, t in zip(model.predict_labels(texts), labels, strict=True))
    assert accuracy / len(labels) > 0.95


def test_same_seed_gives_identical_results():
    texts, labels = make_corpus()
    first = train_model(texts, labels, seed=7, min_df=1)
    second = train_model(texts, labels, seed=7, min_df=1)
    probs_a = first.predict_proba(texts)
    probs_b = second.predict_proba(texts)
    assert (probs_a == probs_b).all()
    metrics_a = evaluate(labels, first.predict_labels(texts), probs_a)
    metrics_b = evaluate(labels, second.predict_labels(texts), probs_b)
    assert metrics_a == metrics_b


def test_save_and_load_round_trip():
    texts, _, model = _train()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "m.joblib"
        save_model(model, path)
        loaded = load_model(path)
    assert (loaded.predict_proba(texts[:10]) == model.predict_proba(texts[:10])).all()
    assert loaded.version == model.version


def test_explain_returns_terms_for_the_predicted_class():
    _, _, model = _train()
    terms = model.explain("verify your account password immediately", "phishing")
    assert terms
    assert {t["term"] for t in terms} & {"verify", "password", "account", "immediately"}
    assert all(t["weight"] > 0 for t in terms)


def test_train_rejects_unknown_labels_and_single_class():
    for labels in (["spam", "ham"], ["spam", "spam"]):
        try:
            train_model(["a b c", "d e f"], labels, min_df=1)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {labels}")


def test_evaluate_known_case():
    y_true = ["legitimate", "legitimate", "legitimate", "legitimate", "phishing", "phishing"]
    y_pred = ["legitimate", "legitimate", "legitimate", "phishing", "phishing", "legitimate"]
    result = evaluate(y_true, y_pred)
    assert result["false_positive_rate_on_legitimate"] == 0.25  # 1 of 4 legitimate flagged
    assert result["per_class"]["phishing"]["recall"] == 0.5
    assert result["per_class"]["phishing"]["precision"] == 0.5
    assert result["n"] == 6


def test_evaluate_single_class_file_reports_recall_only():
    result = evaluate(["phishing"] * 4, ["phishing", "phishing", "phishing", "spam"])
    assert result["per_class"]["phishing"]["recall"] == 0.75
    assert result["false_positive_rate_on_legitimate"] is None
    assert result["pr_auc"] == {}
