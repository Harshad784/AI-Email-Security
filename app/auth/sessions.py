"""Server-side sessions. The browser only holds a random session id in an HttpOnly cookie.
Tokens and the MSAL token cache live here, on the server, and are never sent to the browser.

This in-memory store is for development and single-process use. Sessions are lost on restart.
Replace it with an encrypted database or Redis store before running several workers.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class Session:
    id: str
    expires_at: float
    auth_flow: dict | None = None  # MSAL flow state while a sign-in is in progress
    token_cache: str = ""  # serialized MSAL token cache (contains tokens: never log it)
    user: dict | None = None  # {"name", "username", "account_type"} once signed in


class SessionStore:
    def __init__(self, ttl_seconds: int = 8 * 3600, clock: Callable[[], float] = time.time):
        self._ttl = ttl_seconds
        self._clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def _new_id(self) -> str:
        return secrets.token_urlsafe(32)

    def create(self) -> Session:
        session = Session(id=self._new_id(), expires_at=self._clock() + self._ttl)
        with self._lock:
            self._sessions[session.id] = session
        return session

    def get(self, session_id: str | None) -> Session | None:
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session.expires_at <= self._clock():
                del self._sessions[session_id]
                return None
            return session

    def delete(self, session_id: str | None) -> None:
        if session_id:
            with self._lock:
                self._sessions.pop(session_id, None)

    def rotate(self, session: Session) -> Session:
        """Issue a new session id after sign-in so an old id cannot be reused (session fixation)."""
        with self._lock:
            self._sessions.pop(session.id, None)
            fresh = Session(
                id=self._new_id(),
                expires_at=self._clock() + self._ttl,
                auth_flow=None,
                token_cache=session.token_cache,
                user=session.user,
            )
            self._sessions[fresh.id] = fresh
        return fresh

    def purge_expired(self) -> int:
        now = self._clock()
        with self._lock:
            stale = [sid for sid, s in self._sessions.items() if s.expires_at <= now]
            for sid in stale:
                del self._sessions[sid]
        return len(stale)
