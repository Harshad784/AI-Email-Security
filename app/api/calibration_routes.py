"""Let a user label a random sample of their own emails so the model can be calibrated to their mail.

Only the model's three scores, the label and a hashed message reference are stored. Not the email.
"""
from __future__ import annotations

import random
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.deps import (
    get_auth,
    get_calibration_store,
    get_graph_factory,
    require_reviewer,
    require_session,
    user_calibrator_for,
    user_ref_for,
)
from app.api.mail_routes import _client, _graph_call
from app.auth import MicrosoftAuth, Session
from app.calibration_effect import summarize_effect
from app.config import get_settings
from app.db import CalibrationError, CalibrationStore, fit_for_user
from app.models import model_version
from app.models.classifier import get_model
from app.pipeline import analyze_message, preview_text
from app.reports import hashed_ref
from app.sources import GraphClient, GraphSource

router = APIRouter(prefix="/calibration", tags=["calibration"])


class LabelRequest(BaseModel):
    message_id: str = Field(min_length=1, max_length=1024)
    label: Literal["legitimate", "phishing", "spam"]


def _require_model() -> str:
    if get_model() is None:
        raise HTTPException(status_code=409, detail="No trained model is loaded, so there is nothing to calibrate.")
    return model_version()


def _message_ref(user_ref: str, source_id: str) -> str:
    return hashed_ref(get_settings().report_hash_secret, "calibration", user_ref, source_id)


def _status(store: CalibrationStore, user_ref: str) -> dict:
    version = model_version()
    personal = store.status(user_ref, version)
    org = store.org_status(version)
    return {
        **personal,
        "model_loaded": get_model() is not None,
        "model_version": version,
        "org": org,
        "using": "user" if personal["active"] else "org" if org["active"] else "none",
    }


@router.get("/status")
def status(session: Session = Depends(require_session), store: CalibrationStore = Depends(get_calibration_store)) -> dict:
    return _status(store, user_ref_for(session))


@router.get("/sample")
def sample(
    n: int = Query(10, ge=1, le=20),
    session: Session = Depends(require_session),
    auth: MicrosoftAuth = Depends(get_auth),
    factory: Callable[[str], GraphClient] = Depends(get_graph_factory),
    store: CalibrationStore = Depends(get_calibration_store),
) -> dict:
    """A random draw from the user's recent inbox, skipping emails already labeled."""
    _require_model()
    ref = user_ref_for(session)
    source = GraphSource(_client(session, auth, factory))
    messages = _graph_call(source.fetch, get_settings().graph_max_messages)
    done = store.labeled_refs(ref)
    pool = [m for m in messages if _message_ref(ref, m.source_id) not in done]
    chosen = random.SystemRandom().sample(pool, min(n, len(pool)))
    return {
        "emails": [
            {"id": m.source_id, "subject": m.subject, "from": m.from_raw, "received": m.date,
             "preview": preview_text(m, 300)}
            for m in chosen
        ],
        "unlabeled_in_inbox": len(pool),
        "status": _status(store, ref),
    }


@router.get("/preview")
def preview(
    limit: int = Query(25, ge=1, le=50),
    session: Session = Depends(require_session),
    auth: MicrosoftAuth = Depends(get_auth),
    factory: Callable[[str], GraphClient] = Depends(get_graph_factory),
    store: CalibrationStore = Depends(get_calibration_store),
) -> dict:
    """How the active calibration changes the verdicts on the user's latest emails. Nothing is stored."""
    _require_model()
    calibrator = user_calibrator_for(session, store)
    if calibrator is None:
        raise HTTPException(status_code=409, detail="You have no active calibration for the current model.")
    source = GraphSource(_client(session, auth, factory))
    messages = _graph_call(source.fetch, limit)
    rows = [
        {"id": m.source_id, "subject": m.subject, "from": m.from_raw,
         "before": analyze_message(m), "after": analyze_message(m, calibrator)}
        for m in messages
    ]
    return summarize_effect(rows)


@router.post("/label")
def label(
    body: LabelRequest,
    session: Session = Depends(require_session),
    auth: MicrosoftAuth = Depends(get_auth),
    factory: Callable[[str], GraphClient] = Depends(get_graph_factory),
    store: CalibrationStore = Depends(get_calibration_store),
) -> dict:
    """Record the user's label. The email is re-read from Outlook and scored; only the scores are kept."""
    version = _require_model()
    ref = user_ref_for(session)
    source = GraphSource(_client(session, auth, factory))
    message = _graph_call(source.fetch_one, body.message_id)
    raw = analyze_message(message).get("raw_probabilities")  # scored without any user correction
    if raw is None:
        raise HTTPException(status_code=409, detail="No trained model is loaded, so there is nothing to calibrate.")
    store.add_label(ref, _message_ref(ref, message.source_id), body.label, raw, version)
    return _status(store, ref)


@router.post("/fit")
def fit(session: Session = Depends(require_session), store: CalibrationStore = Depends(get_calibration_store)) -> dict:
    version = _require_model()
    ref = user_ref_for(session)
    try:
        summary = fit_for_user(store, ref, version)
    except CalibrationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"result": summary, "status": _status(store, ref)}


@router.delete("/reset")
def reset(session: Session = Depends(require_session), store: CalibrationStore = Depends(get_calibration_store)) -> dict:
    """Remove this user's labels and calibration."""
    ref = user_ref_for(session)
    store.reset(ref)
    return _status(store, ref)


@router.post("/org/publish")
def publish_org(
    session: Session = Depends(require_reviewer), store: CalibrationStore = Depends(get_calibration_store)
) -> dict:
    """Reviewers only: make your active calibration the default for users who have none of their own."""
    version = _require_model()
    ref = user_ref_for(session)
    try:
        store.publish_org(ref, version)
    except CalibrationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _status(store, ref)


@router.delete("/org")
def remove_org(
    session: Session = Depends(require_reviewer), store: CalibrationStore = Depends(get_calibration_store)
) -> dict:
    store.remove_org()
    return _status(store, user_ref_for(session))
