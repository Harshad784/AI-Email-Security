from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.api.deps import (
    get_auth,
    get_calibration_store,
    get_graph_factory,
    get_review_store,
    require_session,
    user_calibrator_for,
)
from app.auth import MicrosoftAuth, Session
from app.config import get_settings
from app.db import CalibrationStore, ReviewStore
from app.pipeline import analyze_message, display_body, preview_text
from app.reports import build_report
from app.sources import (
    GraphClient,
    GraphError,
    GraphSource,
    GraphThrottled,
    GraphUnauthorized,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/mail", tags=["mail"])

COMPACT_KEYS = (
    "label",
    "probabilities",
    "uncertain",
    "summary",
    "top_signals",
    "model_version",
    "model_only",
    "review_reasons",
    "explanation",
)


def _client(
    session: Session, auth: MicrosoftAuth, factory: Callable[[str], GraphClient]
) -> GraphClient:
    token = auth.get_access_token(session)
    if not token:
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    return factory(token)


def _graph_call(func, *args):
    try:
        return func(*args)
    except GraphUnauthorized as exc:
        raise HTTPException(status_code=401, detail="Microsoft rejected the sign-in. Sign in again.") from exc
    except GraphThrottled as exc:
        raise HTTPException(
            status_code=429,
            detail="Microsoft is rate limiting requests. Try again shortly.",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except GraphError as exc:
        logger.warning("Graph request failed with status %s", exc.status)
        raise HTTPException(status_code=502, detail="Could not read mail from Microsoft") from exc


@router.get("/messages")
def list_messages(
    limit: int = Query(25, ge=1, le=100),
    folder: Literal["inbox", "junk"] = "inbox",
    offset: int = Query(0, ge=0, le=1000),
    session: Session = Depends(require_session),
    auth: MicrosoftAuth = Depends(get_auth),
    factory: Callable[[str], GraphClient] = Depends(get_graph_factory),
    cal_store: CalibrationStore = Depends(get_calibration_store),
) -> JSONResponse:
    """Fetch a page of the newest messages of the Inbox (or Junk), starting after `offset`, and analyze each one.
    The page loads them a few at a time so it can show real progress. Nothing is stored."""
    limit = min(limit, get_settings().graph_max_messages)
    source = GraphSource(_client(session, auth, factory))
    messages = _graph_call(source.fetch, limit, folder, offset)
    calibrator = user_calibrator_for(session, cal_store)

    results = []
    for message in messages:
        entry = {
            "id": message.source_id,
            "subject": message.subject,
            "from": message.from_raw,
            "received": message.date,
            "has_attachments": message.has_attachments,
            "preview": preview_text(message),
        }
        try:
            analysis = analyze_message(message, calibrator)
            entry["analysis"] = {key: analysis[key] for key in COMPACT_KEYS}
        except Exception:  # one odd email must not fail the whole list
            logger.exception("Analysis failed for one message")
            entry["analysis"] = None
        results.append(entry)

    return JSONResponse({"account": session.user, "count": len(results), "offset": offset, "messages": results})


@router.get("/messages/{message_id}")
def get_message(
    message_id: str,
    session: Session = Depends(require_session),
    auth: MicrosoftAuth = Depends(get_auth),
    factory: Callable[[str], GraphClient] = Depends(get_graph_factory),
    cal_store: CalibrationStore = Depends(get_calibration_store),
) -> dict:
    """One message: its text (inert, links defanged) and the full evidence (links, sender, language)."""
    source = GraphSource(_client(session, auth, factory))
    message = _graph_call(source.fetch_one, message_id)
    body, body_truncated = display_body(message)
    return {
        "id": message.source_id,
        "subject": message.subject,
        "from": message.from_raw,
        "received": message.date,
        "has_attachments": message.has_attachments,
        "preview": preview_text(message),
        "body": body,
        "body_truncated": body_truncated,
        "analysis": analyze_message(message, user_calibrator_for(session, cal_store)),
    }


class ReportRequest(BaseModel):
    note: str = Field("", max_length=500, description="Optional note for the reviewer")


@router.post("/messages/{message_id}/report")
def report_message(
    message_id: str,
    body: ReportRequest | None = None,
    session: Session = Depends(require_session),
    auth: MicrosoftAuth = Depends(get_auth),
    factory: Callable[[str], GraphClient] = Depends(get_graph_factory),
    store: ReviewStore = Depends(get_review_store),
    cal_store: CalibrationStore = Depends(get_calibration_store),
) -> dict:
    """Share a redacted record of this email with security reviewers.

    The message is re-read from Outlook with the user's own token, so a report cannot be forged.
    Only a redacted record is stored: no raw body, no full addresses, no link query strings.
    """
    settings = get_settings()
    source = GraphSource(_client(session, auth, factory))
    message = _graph_call(source.fetch_one, message_id)
    analysis = analyze_message(message, user_calibrator_for(session, cal_store))
    report = build_report(
        message,
        analysis,
        (session.user or {}).get("username", ""),
        secret=settings.report_hash_secret,
        user_note=body.note if body else "",
        text_chars=settings.feedback_text_chars,
    )
    report_id, created = store.create_report(report)
    return {
        "report_id": report_id,
        "status": store.get_report(report_id)["status"],
        "already_reported": not created,
    }
