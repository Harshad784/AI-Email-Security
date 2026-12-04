"""Serves the web interface. Files are read from a fixed list, so no request can reach any other file."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
FILES = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
}

router = APIRouter(include_in_schema=False)


def _serve(name: str) -> Response:
    if name not in FILES:
        raise HTTPException(status_code=404, detail="Not found")
    return Response((STATIC_DIR / name).read_bytes(), media_type=FILES[name])


@router.get("/")
def index() -> Response:
    return _serve("index.html")


@router.get("/static/{name}")
def static_file(name: str) -> Response:
    return _serve(name)
