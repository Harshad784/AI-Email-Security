"""Minimal FastAPI service. Week 1 exposes /health, /model/version and /analyze."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.auth_routes import router as auth_router
from app.api.calibration_routes import router as calibration_router
from app.api.mail_routes import router as mail_router
from app.api.review_routes import router as review_router
from app.api.ui_routes import router as ui_router
from app.models import model_version
from app.parsing import ParseError, parse_eml_bytes
from app.pipeline import analyze_message

app = FastAPI(title="Email Analyzer", version="0.3.0")
app.include_router(auth_router)
app.include_router(mail_router)
app.include_router(calibration_router)
app.include_router(review_router)
app.include_router(ui_router)


# Content-Security-Policy for our own pages only. (The /docs page needs scripts from a CDN.)
UI_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
NO_STORE_PREFIXES = ("/auth", "/mail", "/review", "/export", "/calibration")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if path == "/" or path.startswith("/static/"):
        response.headers["Content-Security-Policy"] = UI_CSP
        response.headers["X-Frame-Options"] = "DENY"
    if path.startswith(NO_STORE_PREFIXES):
        response.headers["Cache-Control"] = "no-store"  # mail data must not be cached by the browser
    return response


class AnalyzeRequest(BaseModel):
    raw_email: str = Field(min_length=1, description="Full raw email text, headers included")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/model/version")
def get_model_version() -> dict:
    return {"model_version": model_version()}


@app.post("/analyze")
def analyze(request: AnalyzeRequest) -> dict:
    try:
        message = parse_eml_bytes(request.raw_email.encode("utf-8", errors="replace"))
    except ParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return analyze_message(message)
