"""Minimal FastAPI service. Week 1 exposes /health, /model/version and /analyze."""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.api.auth_routes import router as auth_router
from app.api.mail_routes import router as mail_router
from app.api.review_routes import router as review_router
from app.models import model_version
from app.parsing import ParseError, parse_eml_bytes
from app.pipeline import analyze_message

app = FastAPI(title="Email Analyzer", version="0.3.0")
app.include_router(auth_router)
app.include_router(mail_router)
app.include_router(review_router)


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
