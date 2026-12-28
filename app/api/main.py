"""The Email Analyzer web service."""
from __future__ import annotations

import logging
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.api.auth_routes import router as auth_router
from app.api.calibration_routes import router as calibration_router
from app.api.deps import require_session
from app.api.mail_routes import router as mail_router
from app.api.review_routes import router as review_router
from app.api.ui_routes import router as ui_router
from app.auth import Session
from app.config import get_settings, production_problems
from app.models import model_version
from app.parsing import ParseError, parse_eml_bytes
from app.pipeline import analyze_message

app = FastAPI(title="Email Analyzer", version="0.3.0")
app.include_router(auth_router)
app.include_router(mail_router)
app.include_router(calibration_router)
app.include_router(review_router)
app.include_router(ui_router)

logger = logging.getLogger(__name__)
_problems = production_problems(get_settings())
if _problems:
    if get_settings().session_cookie_secure:  # SESSION_COOKIE_SECURE=true means a real deployment
        raise RuntimeError("Refusing to start: " + " ".join(_problems))
    logger.warning("Setup warning (fine for local testing, not for real users): %s", " ".join(_problems))


# Content-Security-Policy for our own pages only. (The /docs page needs scripts from a CDN.)
UI_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
NO_STORE_PREFIXES = ("/auth", "/mail", "/review", "/export", "/calibration")


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@app.middleware("http")
async def same_origin_only(request: Request, call_next):
    """A second layer against cross-site request forgery, on top of the SameSite cookie: browsers attach an
    Origin header to cross-site POST and DELETE requests, and it must match this server."""
    if request.method not in SAFE_METHODS:
        origin = request.headers.get("origin")
        if origin is not None and (origin == "null" or urlsplit(origin).netloc != request.headers.get("host", "")):
            return JSONResponse({"detail": "Cross-site request blocked"}, status_code=403)
    return await call_next(request)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if get_settings().session_cookie_secure:  # served over HTTPS: tell browsers to keep using it
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if path == "/" or path.startswith("/static/"):
        response.headers["Content-Security-Policy"] = UI_CSP
        response.headers["X-Frame-Options"] = "DENY"
    if path.startswith(NO_STORE_PREFIXES):
        response.headers["Cache-Control"] = "no-store"  # mail data must not be cached by the browser
    return response


class AnalyzeRequest(BaseModel):
    raw_email: str = Field(min_length=1, max_length=5_000_000, description="Full raw email text, headers included")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/model/version")
def get_model_version() -> dict:
    return {"model_version": model_version()}


@app.post("/analyze")
def analyze(request: AnalyzeRequest, _: Session = Depends(require_session)) -> dict:
    try:
        message = parse_eml_bytes(request.raw_email.encode("utf-8", errors="replace"))
    except ParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return analyze_message(message)
