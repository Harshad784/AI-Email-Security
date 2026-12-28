from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from app.api.deps import SESSION_COOKIE, get_auth, get_sessions, is_reviewer, require_session
from app.auth import AuthError, MicrosoftAuth, Session, SessionLimitError, SessionStore
from app.config import get_settings

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_cookie(response: Response, session: Session) -> None:
    settings = get_settings()
    response.set_cookie(
        SESSION_COOKIE,
        session.id,
        max_age=settings.session_ttl_seconds,
        httponly=True,  # not readable by page scripts
        samesite="lax",  # not sent on cross-site POSTs
        secure=settings.session_cookie_secure,
        path="/",
    )


@router.get("/login")
def login(
    auth: MicrosoftAuth = Depends(get_auth), sessions: SessionStore = Depends(get_sessions)
) -> RedirectResponse:
    try:
        session = sessions.create()
    except SessionLimitError as exc:
        raise HTTPException(status_code=503, detail="Too many sign-ins in progress. Try again in a few minutes.") from exc
    try:
        url = auth.start_login(session)
    except AuthError as exc:
        sessions.delete(session.id)
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    response = RedirectResponse(url, status_code=302)
    _set_cookie(response, session)
    return response


@router.get("/callback")
def callback(
    request: Request,
    auth: MicrosoftAuth = Depends(get_auth),
    sessions: SessionStore = Depends(get_sessions),
) -> RedirectResponse:
    session = sessions.get(request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise HTTPException(
            status_code=400,
            detail="Sign-in session expired or cookie missing. Open /auth/login again, "
            "using the same host name as the redirect URI (for example localhost).",
        )
    try:
        auth.finish_login(session, dict(request.query_params))
    except AuthError as exc:
        sessions.delete(session.id)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    fresh = sessions.rotate(session)
    response = RedirectResponse(get_settings().post_login_url, status_code=302)
    _set_cookie(response, fresh)
    return response


@router.get("/me")
def me(session: Session = Depends(require_session)) -> dict:
    return {**(session.user or {}), "is_reviewer": is_reviewer(session)}


@router.post("/logout")
def logout(request: Request, sessions: SessionStore = Depends(get_sessions)) -> JSONResponse:
    """Deletes the server-side session and its tokens. To also revoke the app's permission,
    the user removes it in their Microsoft account's app permissions page."""
    sessions.delete(request.cookies.get(SESSION_COOKIE))
    response = JSONResponse({"status": "signed out"})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response
