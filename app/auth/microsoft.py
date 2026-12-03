"""Microsoft sign-in (authorization code flow) using MSAL.

One flow serves work/school and personal Microsoft accounts when the app registration uses
"Accounts in any organizational directory and personal Microsoft accounts" and the "common"
authority. Scopes are read-only. MSAL adds openid, profile and offline_access by itself and
rejects them if passed in, so they are not listed here.
"""
from __future__ import annotations

import logging
from collections.abc import Callable

from app.auth.sessions import Session
from app.config import Settings

logger = logging.getLogger(__name__)

GRAPH_SCOPES = ["User.Read", "Mail.Read"]
# Tenant id Microsoft uses for personal (consumer) accounts. Used only to label the account type.
PERSONAL_ACCOUNT_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"


class AuthError(Exception):
    """Sign-in could not be completed. The message is safe to show to the user."""


def _default_app_factory(client_id: str, authority: str, client_secret: str, cache):
    import msal  # imported lazily so the rest of the app works without it

    return msal.ConfidentialClientApplication(
        client_id,
        authority=authority,
        client_credential=client_secret,
        token_cache=cache,
    )


def _default_cache_factory():
    import msal

    return msal.SerializableTokenCache()


def account_type(claims: dict) -> str:
    return "personal" if claims.get("tid") == PERSONAL_ACCOUNT_TENANT_ID else "work"


class MicrosoftAuth:
    def __init__(
        self,
        settings: Settings,
        *,
        app_factory: Callable | None = None,
        cache_factory: Callable | None = None,
    ):
        self._settings = settings
        self._app_factory = app_factory or _default_app_factory
        self._cache_factory = cache_factory or _default_cache_factory

    def _cache(self, serialized: str):
        cache = self._cache_factory()
        if serialized:
            cache.deserialize(serialized)
        return cache

    def _app(self, cache):
        s = self._settings
        return self._app_factory(s.ms_client_id, s.ms_authority, s.ms_client_secret, cache)

    def start_login(self, session: Session) -> str:
        """Begin sign-in. Returns the Microsoft URL to send the browser to."""
        app = self._app(self._cache(session.token_cache))
        flow = app.initiate_auth_code_flow(GRAPH_SCOPES, redirect_uri=self._settings.ms_redirect_uri)
        if "auth_uri" not in flow:
            logger.error("Could not start sign-in: %s", flow.get("error"))
            raise AuthError("Could not start Microsoft sign-in")
        session.auth_flow = flow
        return flow["auth_uri"]

    def finish_login(self, session: Session, query_params: dict) -> dict:
        """Complete sign-in from the redirect query string. Returns the user summary."""
        if not session.auth_flow:
            raise AuthError("No sign-in in progress. Start again.")
        cache = self._cache(session.token_cache)
        app = self._app(cache)
        try:
            result = app.acquire_token_by_auth_code_flow(session.auth_flow, query_params)
        except ValueError as exc:  # state mismatch or malformed response
            logger.warning("Sign-in response rejected: %s", type(exc).__name__)
            raise AuthError("Sign-in response was not valid. Start again.") from exc
        finally:
            session.auth_flow = None

        if "access_token" not in result:
            logger.warning("Sign-in failed: %s", result.get("error"))
            raise AuthError("Microsoft sign-in failed or was cancelled")

        claims = result.get("id_token_claims") or {}
        session.token_cache = cache.serialize()
        session.user = {
            "name": claims.get("name", ""),
            "username": claims.get("preferred_username") or claims.get("email", ""),
            "account_type": account_type(claims),
        }
        return session.user

    def get_access_token(self, session: Session) -> str | None:
        """A valid Graph access token for this session, refreshed silently if needed."""
        if not session.user or not session.token_cache:
            return None
        try:
            cache = self._cache(session.token_cache)
            app = self._app(cache)
            accounts = app.get_accounts()
            if not accounts:
                return None
            result = app.acquire_token_silent(GRAPH_SCOPES, account=accounts[0])
            if getattr(cache, "has_state_changed", False):
                session.token_cache = cache.serialize()
            if result and "access_token" in result:
                return result["access_token"]
        except Exception:
            logger.warning("Could not get an access token silently", exc_info=False)
        return None
