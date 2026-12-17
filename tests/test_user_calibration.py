import sqlite3
from unittest import mock

import numpy as np

from app.db import MIN_LABELS, CalibrationError, CalibrationStore, fit_for_user
from app.models import classifier
from app.models.calibration import Calibrator
from app.pipeline import analyze_message
from tests.helpers import load

V1, V2 = "baseline-0.1.0", "baseline-0.2.0"
USER, OTHER = "user-hash-a", "user-hash-b"
# A model that is biased towards spam on this user's mail: legitimate mail scores like this.
BIASED_NORMAL = {"legitimate": 0.20, "phishing": 0.05, "spam": 0.75}
SPAM = {"legitimate": 0.05, "phishing": 0.05, "spam": 0.90}


def _fill(store, normal=24, spam=8, user=USER, version=V1):
    for i in range(normal):
        store.add_label(user, f"n{i}", "legitimate", BIASED_NORMAL, version)
    for i in range(spam):
        store.add_label(user, f"s{i}", "spam", SPAM, version)


def test_labels_are_stored_per_user_and_overwritten_not_duplicated():
    store = CalibrationStore()
    store.add_label(USER, "m1", "spam", SPAM, V1)
    store.add_label(USER, "m1", "legitimate", BIASED_NORMAL, V1)  # the user changed their mind
    store.add_label(OTHER, "m1", "spam", SPAM, V1)
    assert store.status(USER, V1)["labeled"] == 1 and store.status(USER, V1)["class_counts"]["legitimate"] == 1
    assert store.labeled_refs(USER) == {"m1"} and store.status(OTHER, V1)["class_counts"]["spam"] == 1


def test_invalid_label_is_rejected():
    try:
        CalibrationStore().add_label(USER, "m", "maybe", SPAM, V1)
    except CalibrationError:
        return
    raise AssertionError("expected CalibrationError")


def test_nothing_but_scores_and_hashes_is_stored():
    store = CalibrationStore()
    store.add_label(USER, "ref-hash", "spam", SPAM, V1)
    conn: sqlite3.Connection = store._conn
    columns = [r[1] for r in conn.execute("PRAGMA table_info(calibration_labels)")]
    assert columns == ["user_ref", "message_ref", "label", "p_legitimate", "p_phishing", "p_spam",
                       "model_version", "created_at"]
    assert not any(word in " ".join(columns) for word in ("subject", "body", "text", "sender", "address"))


def test_status_tracks_progress_and_stale_labels():
    store = CalibrationStore()
    assert store.status(USER, V1)["can_fit"] is False
    _fill(store, normal=10, spam=5)
    assert store.status(USER, V1)["can_fit"] is False and store.status(USER, V1)["labeled"] == 15
    _fill(store, normal=24, spam=8)
    status = store.status(USER, V1)
    assert status["can_fit"] is True and status["min_labels"] == MIN_LABELS and not status["active"]
    old = store.status(USER, V2)  # the model was retrained: labels made with the old model no longer apply
    assert old["labeled"] == 0 and old["stale_labels"] == 32 and old["can_fit"] is False


def test_fit_requires_enough_labels_of_two_kinds():
    store = CalibrationStore()
    for i in range(MIN_LABELS + 5):
        store.add_label(USER, f"n{i}", "legitimate", BIASED_NORMAL, V1)
    for call, fragment in ((lambda: fit_for_user(store, OTHER, V1), "at least"),
                           (lambda: fit_for_user(store, USER, V1), "two different")):
        try:
            call()
        except CalibrationError as exc:
            assert fragment in str(exc)
        else:
            raise AssertionError("expected CalibrationError")


def test_fit_repairs_the_bias_and_is_saved_for_this_model_only():
    store = CalibrationStore()
    _fill(store)
    summary = fit_for_user(store, USER, V1)
    assert summary["examples"] == 32 and summary["class_counts"] == {"legitimate": 24, "spam": 8}
    # normal mail was being called spam; the correction recovers most of it (it cannot be perfect:
    # one number per class balances the 24 normal emails against the 8 spam ones)
    assert summary["accuracy_before"] < 0.4 and summary["accuracy_after"] >= 0.7
    assert "optimistic" in summary["note"]

    calibrator = store.get_calibrator(USER, V1)
    assert calibrator is not None and calibrator.method == "bias"
    assert store.get_calibrator(USER, V2) is None  # a retrained model needs a fresh calibration
    assert store.get_calibrator(OTHER, V1) is None  # and it belongs to this user alone
    status = store.status(USER, V1)
    assert status["active"] and status["fitted_examples"] == 32 and not status["outdated"]
    assert store.status(USER, V2)["outdated"] is True


def test_reset_removes_labels_and_calibration():
    store = CalibrationStore()
    _fill(store)
    fit_for_user(store, USER, V1)
    _fill(store, user=OTHER)
    store.reset(USER)
    assert store.status(USER, V1)["labeled"] == 0 and store.get_calibrator(USER, V1) is None
    assert store.status(OTHER, V1)["labeled"] == 32  # other users are untouched


class FixedModel:
    version = "fixed-1.0"

    def predict_proba_dict(self, text):
        return dict(BIASED_NORMAL)

    def explain(self, text, label, n=8):
        return []


def test_user_calibration_changes_the_verdict_and_keeps_the_raw_scores():
    message = load("ham_meeting.eml")
    calibrator = Calibrator("bias", bias=[2.5, 0.0, -1.0])  # raises legitimate, lowers spam
    with mock.patch.object(classifier, "get_model", return_value=FixedModel()):
        plain = analyze_message(message)
        corrected = analyze_message(message, calibrator)
    assert plain["label"] == "spam" and plain["model_version"] == "fixed-1.0"
    assert corrected["label"] == "legitimate" and corrected["model_version"] == "fixed-1.0+user"
    assert corrected["raw_probabilities"] == plain["raw_probabilities"] == BIASED_NORMAL  # for fitting later
    assert abs(sum(corrected["probabilities"].values()) - 1.0) < 0.01


def test_without_a_model_there_are_no_raw_scores_to_calibrate():
    result = analyze_message(load("ham_meeting.eml"))  # tests run with the model disabled
    assert result.get("raw_probabilities") is None


def test_fit_output_matches_what_the_calibrator_does():
    store = CalibrationStore()
    _fill(store)
    fit_for_user(store, USER, V1)
    calibrator = store.get_calibrator(USER, V1)
    row = np.array([[BIASED_NORMAL["legitimate"], BIASED_NORMAL["phishing"], BIASED_NORMAL["spam"]]])
    assert calibrator.apply(row)[0].argmax() == 0  # "legitimate" is the first label


def test_status_says_which_model_a_calibration_was_made_for():
    store = CalibrationStore()
    _fill(store)
    fit_for_user(store, USER, V1)
    assert store.status(USER, V1)["fitted_for"] == V1 and not store.status(USER, V1)["outdated"]
    after_retraining = store.status(USER, "baseline-0.1.0-ab12cd34")
    assert after_retraining["fitted_for"] == V1 and after_retraining["outdated"] is True
    assert after_retraining["active"] is False and after_retraining["labeled"] == 0
    assert store.status(OTHER, V1)["fitted_for"] is None


def test_a_reviewer_can_publish_their_calibration_as_the_organization_default():
    store = CalibrationStore()
    _fill(store)
    fit_for_user(store, USER, V1)
    assert store.org_status(V1) == {"exists": False, "active": False, "outdated": False,
                                    "created_at": None, "n_examples": None}
    store.publish_org(USER, V1)

    status = store.org_status(V1)
    assert status["exists"] and status["active"] and status["n_examples"] == 32
    org = store.get_org_calibrator(V1)
    assert org.meta["source"] == "org" and org.bias == store.get_calibrator(USER, V1).bias
    assert store.get_calibrator(OTHER, V1) is None  # others have no personal one, so they fall back to this
    assert store.get_org_calibrator(V2) is None and store.org_status(V2)["outdated"] is True  # a new model needs a new default


def test_publishing_needs_an_active_personal_calibration_and_can_be_removed():
    store = CalibrationStore()
    try:
        store.publish_org(USER, V1)
    except CalibrationError as exc:
        assert "own calibration" in str(exc)
    else:
        raise AssertionError("expected CalibrationError")
    _fill(store)
    fit_for_user(store, USER, V1)
    store.publish_org(USER, V1)
    store.remove_org()
    assert store.get_org_calibrator(V1) is None and store.org_status(V1)["exists"] is False


def test_only_the_correction_numbers_are_shared_not_labels_or_scores():
    store = CalibrationStore()
    _fill(store)
    fit_for_user(store, USER, V1)
    store.publish_org(USER, V1)
    columns = [r[1] for r in store._conn.execute("PRAGMA table_info(org_calibration)")]
    assert columns == ["id", "created_at", "created_by_ref", "model_version", "n_examples", "bias_json"]
    assert store.get_calibrator(USER, V1).meta["source"] == "user"


def test_the_model_version_says_which_calibration_was_used():
    message = load("ham_meeting.eml")
    with mock.patch.object(classifier, "get_model", return_value=FixedModel()):
        org = analyze_message(message, Calibrator("bias", bias=[1.0, 0.0, 0.0], meta={"source": "org"}))
        own = analyze_message(message, Calibrator("bias", bias=[1.0, 0.0, 0.0], meta={"source": "user"}))
        bare = analyze_message(message, Calibrator("bias", bias=[1.0, 0.0, 0.0]))
    assert org["model_version"].endswith("+org") and own["model_version"].endswith("+user")
    assert bare["model_version"].endswith("+user")  # the default
