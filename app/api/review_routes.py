"""Review queue, decisions, metrics, and CSV exports. Reviewer access only."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api.deps import get_review_store, require_reviewer
from app.auth import Session
from app.config import get_settings
from app.db import (
    InvalidTransition,
    NotFound,
    ReviewStore,
    ReviewValidationError,
)
from app.db.reviews import ALL_STATUSES, OPEN_STATUSES
from app.exports import FEEDBACK_COLUMNS, INCIDENT_COLUMNS, to_csv
from app.reports import reporter_ref

router = APIRouter(tags=["review"])


class ResolveRequest(BaseModel):
    decision: Literal["confirm", "correct"]
    final_label: Literal["legitimate", "phishing", "spam"] | None = None
    note: str = Field("", max_length=500)


def _actor(session: Session) -> str:
    return (session.user or {}).get("username", "unknown")


def _block_self_review(store: ReviewStore, report_id: str, session: Session) -> None:
    """With ALLOW_SELF_REVIEW=false, nobody may claim, resolve or close a report they filed themselves."""
    settings = get_settings()
    if settings.allow_self_review:
        return
    try:
        owner = store.reporter_ref_of(report_id)
    except NotFound:
        return  # the real handler produces the 404
    if owner == reporter_ref(settings.report_hash_secret, _actor(session)):
        raise HTTPException(status_code=403, detail="You cannot review a report you filed. Another reviewer must do it.")


def _guard(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except NotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidTransition as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ReviewValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _csv_response(text: str, filename: str) -> Response:
    return Response(
        text,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# Fixed paths are declared before /review/{report_id} so they are not read as ids.
@router.get("/review/queue")
def queue(
    status: list[str] = Query(default=list(OPEN_STATUSES)),
    limit: int = Query(100, ge=1, le=500),
    _: Session = Depends(require_reviewer),
    store: ReviewStore = Depends(get_review_store),
) -> dict:
    bad = [s for s in status if s not in ALL_STATUSES]
    if bad:
        raise HTTPException(status_code=422, detail=f"Unknown status: {', '.join(bad)}")
    items = store.list_reports(statuses=tuple(status), limit=limit)
    return {"count": len(items), "items": items}


@router.get("/review/stats")
def stats(
    _: Session = Depends(require_reviewer), store: ReviewStore = Depends(get_review_store)
) -> dict:
    return store.stats()


@router.get("/review/{report_id}")
def get_report(
    report_id: str,
    _: Session = Depends(require_reviewer),
    store: ReviewStore = Depends(get_review_store),
) -> dict:
    return _guard(store.get_report, report_id)


@router.post("/review/{report_id}/claim")
def claim(
    report_id: str,
    session: Session = Depends(require_reviewer),
    store: ReviewStore = Depends(get_review_store),
) -> dict:
    _block_self_review(store, report_id, session)
    return _guard(store.claim, report_id, _actor(session))


@router.post("/review/{report_id}/resolve")
def resolve(
    report_id: str,
    body: ResolveRequest,
    session: Session = Depends(require_reviewer),
    store: ReviewStore = Depends(get_review_store),
) -> dict:
    _block_self_review(store, report_id, session)
    return _guard(
        store.resolve, report_id, _actor(session), body.decision, body.final_label, body.note
    )


@router.post("/review/{report_id}/close")
def close(
    report_id: str,
    session: Session = Depends(require_reviewer),
    store: ReviewStore = Depends(get_review_store),
) -> dict:
    _block_self_review(store, report_id, session)
    return _guard(store.close, report_id, _actor(session))


@router.get("/export/incidents.csv")
def export_incidents(
    status: list[str] = Query(default=[]),
    label: Literal["legitimate", "phishing", "spam"] | None = None,
    since: str | None = Query(None, description="ISO time, for example 2026-11-01T00:00:00Z"),
    until: str | None = None,
    _: Session = Depends(require_reviewer),
    store: ReviewStore = Depends(get_review_store),
) -> Response:
    bad = [s for s in status if s not in ALL_STATUSES]
    if bad:
        raise HTTPException(status_code=422, detail=f"Unknown status: {', '.join(bad)}")
    rows = store.list_reports(
        statuses=tuple(status) or None, label=label, since=since, until=until, limit=1000
    )
    return _csv_response(to_csv(rows, INCIDENT_COLUMNS), "incidents.csv")


@router.get("/export/feedback.csv")
def export_feedback(
    _: Session = Depends(require_reviewer), store: ReviewStore = Depends(get_review_store)
) -> Response:
    """Reviewer-corrected examples in the columns scripts/train_baseline.py --feedback reads."""
    return _csv_response(to_csv(store.feedback_rows(), FEEDBACK_COLUMNS), "feedback.csv")
