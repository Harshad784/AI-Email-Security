import csv
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from evaluate import evaluate_csv  # noqa: E402
from train_baseline import run_training  # noqa: E402

from tests.synthetic import make_corpus  # noqa: E402


def _write_csv(path: Path, texts, labels):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["source", "label", "sender", "subject", "body", "content_hash"]
        )
        writer.writeheader()
        for i, (text, label) in enumerate(zip(texts, labels, strict=True)):
            subject, _, body = text.partition(" ")
            writer.writerow(
                {"source": "synthetic", "label": label, "sender": "", "subject": subject,
                 "body": body, "content_hash": str(i)}
            )


def test_training_and_evaluation_scripts_end_to_end():
    texts, labels = make_corpus(n_per_class=60)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        data = tmp / "merged.csv"
        _write_csv(data, texts, labels)

        metrics = run_training(
            data, tmp / "m.joblib", tmp / "metrics.json", seed=3, test_size=0.25, min_df=1
        )
        assert (tmp / "m.joblib").is_file() and (tmp / "metrics.json").is_file()
        assert metrics["macro_f1"] > 0.9
        assert metrics["meta"]["n_train"] + metrics["meta"]["n_validation"] == 180
        assert len(metrics["meta"]["data_sha256"]) == 64

        again = run_training(
            data, tmp / "m2.joblib", tmp / "metrics2.json", seed=3, test_size=0.25, min_df=1
        )
        assert again["per_class"] == metrics["per_class"]  # same seed, same metrics

        phish_only = tmp / "phish.csv"
        p_texts = [t for t, y in zip(texts, labels, strict=True) if y == "phishing"]
        _write_csv(phish_only, p_texts, ["phishing"] * len(p_texts))
        report = evaluate_csv(tmp / "m.joblib", phish_only)
        assert report["per_class"]["phishing"]["recall"] > 0.9
        assert report["false_positive_rate_on_legitimate"] is None
