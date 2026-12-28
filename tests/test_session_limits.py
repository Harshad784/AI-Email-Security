import pytest

from app.auth import SessionLimitError, SessionStore
from app.config import DEFAULT_HASH_SECRET, Settings, production_problems


def _store(**kwargs):
    now = [1000.0]
    return SessionStore(clock=lambda: now[0], **kwargs), now


def test_a_sign_in_attempt_expires_quickly_but_a_signed_in_session_lives_on():
    store, now = _store(ttl_seconds=8 * 3600, pending_ttl_seconds=900)
    attempt, abandoned = store.create(), store.create()
    attempt.user = {"name": "Pat"}
    signed_in = store.rotate(attempt)  # what the sign-in callback does
    now[0] += 901
    assert store.get(abandoned.id) is None and store.get(signed_in.id) is not None
    now[0] += 8 * 3600
    assert store.get(signed_in.id) is None


def test_the_pending_lifetime_never_exceeds_the_normal_one():
    store, now = _store(ttl_seconds=60, pending_ttl_seconds=900)
    session = store.create()
    now[0] += 61
    assert store.get(session.id) is None


def test_a_full_store_drops_old_sign_in_attempts_to_make_room():
    store, _ = _store(max_sessions=3)
    first = store.create()
    store.create(), store.create()
    newest = store.create()
    assert store.get(first.id) is None and store.get(newest.id) is not None


def test_signed_in_users_are_never_evicted_and_the_store_refuses_instead():
    store, _ = _store(max_sessions=2)
    users = [store.create(), store.create()]
    for s in users:
        s.user = {"name": "Someone"}
    with pytest.raises(SessionLimitError):
        store.create()
    assert all(store.get(s.id) is not None for s in users)


def test_expired_sessions_make_room_before_anyone_is_dropped():
    store, now = _store(max_sessions=2, ttl_seconds=100, pending_ttl_seconds=100)
    a, b = store.create(), store.create()
    a.user, b.user = {"name": "A"}, {"name": "B"}
    now[0] += 101
    assert store.get(store.create().id) is not None


def _settings(secret):
    return Settings(attachments_enabled=False, max_eml_bytes=1, max_csv_bytes=1, max_csv_rows=1,
                    report_hash_secret=secret)


def test_the_default_hashing_secret_is_flagged_as_unsafe():
    assert "REPORT_HASH_SECRET" in production_problems(_settings(DEFAULT_HASH_SECRET))[0]
    assert production_problems(_settings("a-long-private-phrase-2026")) == []
