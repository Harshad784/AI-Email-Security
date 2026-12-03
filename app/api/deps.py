"""Shared FastAPI dependencies. Tests replace these with fakes through dependency_overrides."""
from __future__ import annotations

from collections.abc import Callable
from functools import lru_cache

from fastapi import Depends, HTTPException, Request

from app.auth import MicrosoftAuth, Session, SessionStore
from app.config import get_settings
from app.db import ReviewStore
from app.sources import GraphClient

SESSION_COOKIE = "ea_session"


@lru_cache
def get_sessions() -> SessionStore:
    return SessionStore(ttl_seconds=get_settings().session_ttl_seconds)


@lru_cache
def _auth_singleton() -> MicrosoftAuth:
    return MicrosoftAuth(get_settings())


def get_auth() -> MicrosoftAuth:
    if not get_settings().ms_configured:
        raise HTTPException(
            status_code=503,
            detail="Microsoft sign-in is not configured. Set MS_CLIENT_ID and MS_CLIENT_SECRET.",
        )
    return _auth_singleton()


def get_graph_factory() -> Callable[[str], GraphClient]:
    base_url = get_settings().graph_base_url
    return lambda token: GraphClient(token, base_url=base_url)


def require_session(
    request: Request, sessions: SessionStore = Depends(get_sessions)
) -> Session:
    session = sessions.get(request.cookies.get(SESSION_COOKIE))
    if session is None or not session.user:
        raise HTTPException(status_code=401, detail="Not signed in")
    return session


@lru_cache
def get_review_store() -> ReviewStore:
    return ReviewStore(get_settings().database_path)


def is_reviewer(session: Session) -> bool:
    username = ((session.user or {}).get("username") or "").strip().lower()
    return username in get_settings().reviewer_set


def require_reviewer(session: Session = Depends(require_session)) -> Session:
    if not is_reviewer(session):
        raise HTTPException(
            status_code=403,
            detail="Reviewer access required. Reviewers are listed in REVIEWER_USERNAMES.",
        )
    return session
