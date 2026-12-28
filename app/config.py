"""Runtime settings, read from environment variables on every call (easy to override in tests)."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


DEFAULT_HASH_SECRET = "change-me-in-production"


@dataclass(frozen=True)
class Settings:
    # Attachments are off by default. Even when on, v1 only records metadata
    # (filename, type, size, SHA-256) and never opens or renders the contents.
    attachments_enabled: bool
    max_eml_bytes: int
    max_csv_bytes: int
    max_csv_rows: int
    # Microsoft sign-in (Entra ID) and Graph. Secrets come from environment variables only.
    ms_client_id: str = ""
    ms_client_secret: str = ""
    ms_authority: str = "https://login.microsoftonline.com/common"
    ms_redirect_uri: str = "http://localhost:8000/auth/callback"
    post_login_url: str = "/"
    session_cookie_secure: bool = False  # set SESSION_COOKIE_SECURE=true behind HTTPS
    session_ttl_seconds: int = 8 * 3600
    graph_base_url: str = "https://graph.microsoft.com/v1.0"
    graph_max_messages: int = 100
    # Review queue and feedback
    database_path: str = "data/review.sqlite"
    reviewer_usernames: str = ""  # comma-separated Microsoft usernames allowed to review
    feedback_text_chars: int = 2000  # redacted text kept per report for retraining (0 = keep none)
    report_hash_secret: str = DEFAULT_HASH_SECRET
    allow_self_review: bool = True  # set ALLOW_SELF_REVIEW=false so reviewers cannot resolve their own reports
    retention_days: int = 90  # scripts/purge_old_data.py deletes reports older than this

    @property
    def reviewer_set(self) -> frozenset[str]:
        return frozenset(u.strip().lower() for u in self.reviewer_usernames.split(",") if u.strip())

    @property
    def ms_configured(self) -> bool:
        return bool(self.ms_client_id and self.ms_client_secret)


def get_settings() -> Settings:
    return Settings(
        attachments_enabled=_env_bool("ATTACHMENTS_ENABLED", False),
        max_eml_bytes=_env_int("MAX_EML_BYTES", 5 * 1024 * 1024),
        max_csv_bytes=_env_int("MAX_CSV_BYTES", 20 * 1024 * 1024),
        max_csv_rows=_env_int("MAX_CSV_ROWS", 10_000),
        ms_client_id=os.environ.get("MS_CLIENT_ID", "").strip(),
        ms_client_secret=os.environ.get("MS_CLIENT_SECRET", "").strip(),
        ms_authority=os.environ.get(
            "MS_AUTHORITY", "https://login.microsoftonline.com/common"
        ).strip(),
        ms_redirect_uri=os.environ.get(
            "MS_REDIRECT_URI", "http://localhost:8000/auth/callback"
        ).strip(),
        post_login_url=os.environ.get("POST_LOGIN_URL", "/").strip(),
        session_cookie_secure=_env_bool("SESSION_COOKIE_SECURE", False),
        session_ttl_seconds=_env_int("SESSION_TTL_SECONDS", 8 * 3600),
        graph_base_url=os.environ.get("GRAPH_BASE_URL", "https://graph.microsoft.com/v1.0").strip(),
        graph_max_messages=_env_int("GRAPH_MAX_MESSAGES", 100),
        database_path=os.environ.get("DATABASE_PATH", "data/review.sqlite").strip(),
        reviewer_usernames=os.environ.get("REVIEWER_USERNAMES", "").strip(),
        feedback_text_chars=_env_int("FEEDBACK_TEXT_CHARS", 2000),
        report_hash_secret=os.environ.get("REPORT_HASH_SECRET", DEFAULT_HASH_SECRET),
        allow_self_review=_env_bool("ALLOW_SELF_REVIEW", True),
        retention_days=_env_int("RETENTION_DAYS", 90),
    )


def production_problems(settings: Settings) -> list[str]:
    """Setup mistakes that are unsafe once real users sign in."""
    problems = []
    if settings.report_hash_secret == DEFAULT_HASH_SECRET:
        problems.append("REPORT_HASH_SECRET is still the default value, so anyone could recompute the hashed references.")
    return problems
