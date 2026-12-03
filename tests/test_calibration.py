import os
import random
import sys
import tempfile
from pathlib import Path
from unittest import mock

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from calibrate_model import build_calibrator  # noqa: E402
from calibration_experiment import run_experiment  # noqa: E402

from app.models import classifier  # noqa: E402
from app.models.baseline import LABELS, save_model, train_model  # noqa: E402
from app.models.calibration import fit_calibrator, load_calibrator, save_calibrator  # noqa: E402
from app.pipeline import analyze_message  # noqa: E402
from tests.helpers import load  # noqa: E402
from tests.synthetic import FILLER, LEGIT, SPAM, make_corpus  # noqa: E402


def _shifted_domain(n=300, seed=1):
    """A 'new source': its legitimate mail is full of spammy wording, but its spam has even more."""
    rng = random.Random(seed)
    texts, labels = [], []
    for _ in range(n):
        texts.append(f"{rng.choice(LEGIT)} {rng.choice(SPAM)} {rng.choice(SPAM)} {rng.choice(FILLER)}")
        labels.append("legitimate")
        spam = rng.choice(SPAM)
        texts.append(f"{spam} {rng.choice(SPAM)} {rng.choice(SPAM)} {rng.choice(SPAM)} {rng.choice(FILLER)}")
        labels.append("spam")
    return texts, labels


def _model():
    texts, labels = make_corpus(n_per_class=60)
    return train_model(texts, labels, min_df=1)


def test_recalibration_repairs_a_model_that_misjudges_a_new_source():
    texts, labels = _shifted_domain()
    for method in ("bias", "full"):
        report = run_experiment(_model(), texts, labels, sizes=(20, 60, 120), pool_fraction=0.4, method=method)
        rows = {row["calibration_examples"]: row for row in report["results"]}
        assert report["method"] == method and report["test_examples"] == 360
        assert rows[0]["false_positive_rate"] > 0.5  # as trained, legitimate mail is called spam
        assert rows[120]["false_positive_rate"] < rows[0]["false_positive_rate"]
        assert rows[120]["accuracy"] > rows[0]["accuracy"]


def test_sizes_larger_than_the_pool_are_skipped_and_results_are_reproducible():
    texts, labels = _shifted_domain(n=50)
    first = run_experiment(_model(), texts, labels, sizes=(10, 5000), pool_fraction=0.3)
    again = run_experiment(_model(), texts, labels, sizes=(10, 5000), pool_fraction=0.3)
    assert [r["calibration_examples"] for r in first["results"]] == [0, 10]
    assert first == again


def test_bias_method_keeps_a_class_that_is_missing_from_the_sample():
    model = _model()
    texts, labels = _shifted_domain(n=60)  # only legitimate and spam: no phishing in the sample
    proba = model.predict_proba(texts)
    phishing_text = ["verify your account password immediately"]

    bias = fit_calibrator(proba, labels, method="bias")
    full = fit_calibrator(proba, labels, method="full")
    phishing_column = LABELS.index("phishing")
    assert bias.apply(model.predict_proba(phishing_text))[0].argmax() == phishing_column
    assert full.apply(model.predict_proba(phishing_text))[0, phishing_column] == 0.0  # erased
    assert abs(bias.apply(proba).sum(axis=1) - 1).max() < 1e-9


def test_bias_learns_larger_correction_for_the_misjudged_class():
    model = _model()
    texts, labels = _shifted_domain(n=80)
    calibrator = build_calibrator(model, [{"text": t, "label": y} for t, y in zip(texts, labels, strict=True)])
    bias = calibrator.meta["bias"]
    assert bias["legitimate"] > bias["spam"]  # legitimate mail had been pushed towards spam
    assert calibrator.meta["n_examples"] == 160


def test_calibrator_round_trip_and_validation():
    model = _model()
    texts, labels = _shifted_domain(n=40)
    calibrator = fit_calibrator(model.predict_proba(texts), labels)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cal.joblib"
        save_calibrator(calibrator, path)
        loaded = load_calibrator(path)
    sample = model.predict_proba(texts[:5])
    assert np.allclose(loaded.apply(sample), calibrator.apply(sample))
    for bad in (
        lambda: fit_calibrator(sample, ["spam"] * 5, method="nonsense"),
        lambda: fit_calibrator(sample, ["ham"] * 5),
        lambda: fit_calibrator(sample, ["spam"] * 4),
        lambda: fit_calibrator(sample, ["spam"] * 5, method="full"),  # one class only
    ):
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_model_with_calibrator_reports_a_plus_cal_version():
    model = _model()
    texts, labels = _shifted_domain(n=40)
    assert model.display_version == model.version
    before = model.predict_proba(texts[:3])
    model.calibrator = fit_calibrator(model.predict_proba(texts), labels)
    assert model.display_version == f"{model.version}+cal"
    assert not np.allclose(model.predict_proba(texts[:3]), before)
    assert abs(model.predict_proba(texts[:3]).sum(axis=1) - 1).max() < 1e-9


def test_app_applies_the_calibration_file_named_in_the_environment():
    model = _model()
    texts, labels = _shifted_domain(n=40)
    calibrator = fit_calibrator(model.predict_proba(texts), labels)
    with tempfile.TemporaryDirectory() as tmp:
        model_path, cal_path = Path(tmp) / "m.joblib", Path(tmp) / "c.joblib"
        save_model(model, model_path)
        save_calibrator(calibrator, cal_path)

        with mock.patch.dict(os.environ, {"MODEL_PATH": str(model_path), "CALIBRATION_PATH": ""}):
            classifier.reset_model_cache()
            plain = analyze_message(load("ham_meeting.eml"))["model_version"]
        with mock.patch.dict(os.environ, {"MODEL_PATH": str(model_path), "CALIBRATION_PATH": str(cal_path)}):
            classifier.reset_model_cache()
            calibrated = analyze_message(load("ham_meeting.eml"))["model_version"]
            assert classifier.model_version() == calibrated
        with mock.patch.dict(
            os.environ, {"MODEL_PATH": str(model_path), "CALIBRATION_PATH": str(Path(tmp) / "missing.joblib")}
        ):
            classifier.reset_model_cache()
            missing = analyze_message(load("ham_meeting.eml"))["model_version"]
        classifier.reset_model_cache()
    assert not plain.endswith("+cal") and calibrated == plain + "+cal" and missing == plain
