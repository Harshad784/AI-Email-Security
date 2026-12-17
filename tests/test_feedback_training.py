import csv
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from train_baseline import run_training  # noqa: E402

from app.models.baseline import load_model, train_model  # noqa: E402
from app.models.data import read_labeled_csv  # noqa: E402

NOTICE = "account security notice new app connected to your account"
PHISH = ["account security notice verify password now", "security notice your account is locked"]
SPAM = ["buy cheap pills discount offer", "huge sale free gift today"]
LEGIT = ["meeting agenda for tomorrow", "lunch at noon project update"]


def _base(n=30):
    texts, labels = [], []
    for label, templates in (("phishing", PHISH), ("spam", SPAM), ("legitimate", LEGIT)):
        for i in range(n):
            texts.append(f"{templates[i % 2]} ref{i % 5}")
            labels.append(label)
    return texts, labels


def _write(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["source", "label", "sender", "subject", "body", "content_hash"]
        )
        writer.writeheader()
        writer.writerows(rows)


def test_weighted_corrections_fix_a_learned_bias():
    texts, labels = _base()
    before = train_model(texts, labels, min_df=1)
    assert before.predict_labels([NOTICE]) == ["phishing"]  # the bias: notices look like phishing

    fb_texts = [f"{NOTICE} v{i}" for i in range(10)]
    after = train_model(
        texts + fb_texts, labels + ["legitimate"] * 10, min_df=1,
        sample_weight=[1.0] * len(texts) + [5.0] * len(fb_texts),
    )
    assert after.predict_labels([NOTICE]) == ["legitimate"]
    # ordinary phishing is still caught
    assert after.predict_labels(["security notice verify password now"]) == ["phishing"]


def test_sample_weight_length_is_checked():
    try:
        train_model(["a b", "c d"], ["spam", "phishing"], min_df=1, sample_weight=[1.0])
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_training_script_accepts_reviewer_feedback():
    texts, labels = _base()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        main_rows = [
            {"source": "t", "label": y, "sender": "", "subject": "", "body": x, "content_hash": str(i)}
            for i, (x, y) in enumerate(zip(texts, labels, strict=True))
        ]
        _write(tmp / "merged.csv", main_rows)
        fb_rows = [
            {"source": "feedback", "label": "legitimate", "sender": "", "subject": "",
             "body": f"{NOTICE} v{i}", "content_hash": f"fb{i}"}
            for i in range(10)
        ]
        _write(tmp / "feedback.csv", fb_rows)

        plain = run_training(tmp / "merged.csv", tmp / "a.joblib", tmp / "a.json", min_df=1)
        assert plain["meta"]["n_feedback"] == 0
        with_fb = run_training(
            tmp / "merged.csv", tmp / "b.joblib", tmp / "b.json", min_df=1,
            feedback=tmp / "feedback.csv", feedback_weight=5.0,
        )
        assert with_fb["meta"]["n_feedback"] == 10 and with_fb["meta"]["feedback_weight"] == 5.0
        assert len(with_fb["meta"]["feedback_sha256"]) == 64
        assert with_fb["n"] == plain["n"]  # feedback never enters the validation split
        model = load_model(tmp / "b.joblib")
        assert model.predict_labels([NOTICE]) == ["legitimate"]


def test_feedback_export_columns_are_readable_by_the_trainer():
    from app.db import ReviewStore
    from app.exports import FEEDBACK_COLUMNS, to_csv
    from app.pipeline import analyze_message
    from app.reports import build_report
    from tests.helpers import load

    store = ReviewStore()
    message = load("ham_meeting.eml")
    report = build_report(message, analyze_message(message), "u@example.com", secret="s")
    report.update(model_label="phishing", uncertain=True, model_only=True)
    report_id, _ = store.create_report(report)
    store.claim(report_id, "rev")
    store.resolve(report_id, "rev", "correct", "legitimate", "real")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "feedback.csv"
        path.write_text(to_csv(store.feedback_rows(), FEEDBACK_COLUMNS), encoding="utf-8")
        texts, labels, skipped = read_labeled_csv(path)
    assert labels == ["legitimate"] and skipped == 0 and "planning meeting" in texts[0]


def test_holdout_source_validates_only_on_the_held_out_source():
    texts, labels = _base()
    rows = []
    for i, (text, label) in enumerate(zip(texts, labels, strict=True)):
        source = "alpha" if i % 3 else "beta"  # both sources hold all three labels
        rows.append({"source": source, "label": label, "sender": "", "subject": "",
                     "body": text, "content_hash": str(i)})
    beta = [r for r in rows if r["source"] == "beta"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        _write(tmp / "merged.csv", rows)
        metrics = run_training(
            tmp / "merged.csv", tmp / "m.joblib", tmp / "m.json", min_df=1, holdout_source="beta"
        )
        assert metrics["n"] == len(beta) == metrics["meta"]["n_validation"]
        assert metrics["meta"]["n_train"] == len(rows) - len(beta)
        assert metrics["meta"]["holdout_source"] == "beta"
        assert sum(metrics["meta"]["validation_class_counts"].values()) == len(beta)
        try:
            run_training(tmp / "merged.csv", tmp / "x.joblib", tmp / "x.json", min_df=1,
                         holdout_source="missing")
        except SystemExit as exc:
            assert "missing" in str(exc)
        else:
            raise AssertionError("expected SystemExit for an unknown source")


def test_each_training_run_gets_a_version_that_follows_the_data_and_settings():
    texts, labels = _base()
    rows = [{"source": "t", "label": y, "sender": "", "subject": "", "body": x, "content_hash": str(i)}
            for i, (x, y) in enumerate(zip(texts, labels, strict=True))]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        _write(tmp / "merged.csv", rows)
        _write(tmp / "feedback.csv", [{"source": "feedback", "label": "legitimate", "sender": "", "subject": "",
                                       "body": f"{NOTICE} v{i}", "content_hash": f"fb{i}"} for i in range(10)])
        first = run_training(tmp / "merged.csv", tmp / "a.joblib", tmp / "a.json", min_df=1)
        same = run_training(tmp / "merged.csv", tmp / "b.joblib", tmp / "b.json", min_df=1)
        run_training(tmp / "merged.csv", tmp / "c.joblib", tmp / "c.json", min_df=1, seed=7)
        run_training(tmp / "merged.csv", tmp / "d.joblib", tmp / "d.json", min_df=1,
                                     feedback=tmp / "feedback.csv")
        versions = [load_model(tmp / f"{n}.joblib").version for n in "abcd"]
    assert first["model_version"] == versions[0]
    assert versions[0] == versions[1]  # same data and settings: the same model, so a calibration stays valid
    assert len({versions[0], versions[2], versions[3]}) == 3  # a different seed or new data: a new model
    assert all(v.startswith("baseline-0.1.0-") and len(v.split("-")[-1]) == 8 for v in versions)
    assert same["per_class"] == first["per_class"]
