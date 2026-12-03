from app.auth import GRAPH_SCOPES, AuthError, MicrosoftAuth, SessionStore
from app.auth.microsoft import PERSONAL_ACCOUNT_TENANT_ID
from app.config import Settings


def _settings():
    return Settings(
        attachments_enabled=False, max_eml_bytes=1, max_csv_bytes=1, max_csv_rows=1,
        ms_client_id="client-id", ms_client_secret="secret",
        ms_redirect_uri="http://localhost:8000/auth/callback",
    )


class FakeCache:
    def __init__(self):
        self.data = ""
        self.has_state_changed = False

    def deserialize(self, text):
        self.data = text

    def serialize(self):
        return self.data or "cache-v1"


class FakeMsalApp:
    """Records calls and returns scripted results, like msal.ConfidentialClientApplication."""

    def __init__(self, cache, *, token_result=None, accounts=None, flow=None):
        self.cache = cache
        self.token_result = token_result
        self.accounts = accounts if accounts is not None else [{"username": "u@example.com"}]
        self.flow = flow if flow is not None else {"auth_uri": "https://login.example/authorize?x=1", "state": "s"}
        self.scopes_seen = None
        self.redirect_seen = None
        self.silent_scopes = None

    def initiate_auth_code_flow(self, scopes, redirect_uri=None):
        self.scopes_seen, self.redirect_seen = scopes, redirect_uri
        return self.flow

    def acquire_token_by_auth_code_flow(self, flow, params):
        if self.token_result == "raise":
            raise ValueError("state mismatch")
        return self.token_result

    def get_accounts(self):
        return self.accounts

    def acquire_token_silent(self, scopes, account=None):
        self.silent_scopes = scopes
        self.cache.has_state_changed = True
        return self.token_result


def _auth(**app_kwargs):
    apps = []

    def factory(client_id, authority, secret, cache):
        assert client_id == "client-id" and secret == "secret"
        assert authority.endswith("/common")
        app = FakeMsalApp(cache, **app_kwargs)
        apps.append(app)
        return app

    return MicrosoftAuth(_settings(), app_factory=factory, cache_factory=FakeCache), apps


def test_session_store_create_get_delete():
    store = SessionStore(ttl_seconds=60)
    session = store.create()
    assert len(session.id) >= 40  # unguessable
    assert store.get(session.id) is session
    store.delete(session.id)
    assert store.get(session.id) is None
    assert store.get(None) is None and store.get("nope") is None


def test_session_expiry_and_purge():
    now = [1000.0]
    store = SessionStore(ttl_seconds=10, clock=lambda: now[0])
    a, b = store.create(), store.create()
    now[0] = 1011.0
    assert store.get(a.id) is None
    assert store.purge_expired() == 1  # b was still in the store
    assert store.get(b.id) is None


def test_rotate_issues_new_id_and_keeps_data():
    store = SessionStore()
    session = store.create()
    session.user, session.token_cache = {"name": "A"}, "cache"
    fresh = store.rotate(session)
    assert fresh.id != session.id
    assert store.get(session.id) is None
    assert store.get(fresh.id).user == {"name": "A"} and fresh.token_cache == "cache"


def test_scopes_are_read_only_and_exclude_reserved_scopes():
    assert set(GRAPH_SCOPES) == {"User.Read", "Mail.Read"}
    assert not any("Write" in s or "Send" in s for s in GRAPH_SCOPES)
    assert "offline_access" not in GRAPH_SCOPES  # MSAL adds it itself and rejects it if passed


def test_start_login_returns_microsoft_url_and_stores_flow():
    auth, apps = _auth()
    session = SessionStore().create()
    url = auth.start_login(session)
    assert url.startswith("https://login.example/authorize")
    assert session.auth_flow == apps[0].flow
    assert apps[0].scopes_seen == GRAPH_SCOPES
    assert apps[0].redirect_seen == "http://localhost:8000/auth/callback"


def test_start_login_failure_raises_auth_error():
    auth, _ = _auth(flow={"error": "invalid_client"})
    try:
        auth.start_login(SessionStore().create())
    except AuthError:
        return
    raise AssertionError("expected AuthError")


def test_finish_login_work_and_personal_accounts():
    for tid, expected in (("contoso-tenant-id", "work"), (PERSONAL_ACCOUNT_TENANT_ID, "personal")):
        result = {
            "access_token": "tok",
            "id_token_claims": {"name": "Pat", "preferred_username": "pat@example.com", "tid": tid},
        }
        auth, _ = _auth(token_result=result)
        session = SessionStore().create()
        auth.start_login(session)
        user = auth.finish_login(session, {"code": "c", "state": "s"})
        assert user == {"name": "Pat", "username": "pat@example.com", "account_type": expected}
        assert session.auth_flow is None
        assert session.token_cache  # tokens are kept server-side
        assert "tok" not in str(user)  # and never returned to the caller


def test_finish_login_rejects_errors_and_bad_state():
    for token_result in ({"error": "access_denied"}, "raise"):
        auth, _ = _auth(token_result=token_result)
        session = SessionStore().create()
        auth.start_login(session)
        try:
            auth.finish_login(session, {"error": "x"})
        except AuthError:
            assert session.user is None and session.auth_flow is None
        else:
            raise AssertionError("expected AuthError")


def test_finish_login_without_start_is_rejected():
    auth, _ = _auth()
    try:
        auth.finish_login(SessionStore().create(), {})
    except AuthError:
        return
    raise AssertionError("expected AuthError")


def test_get_access_token_silent_refresh_and_cache_persisted():
    auth, apps = _auth(token_result={"access_token": "fresh-token"})
    session = SessionStore().create()
    session.user, session.token_cache = {"name": "A"}, "old-cache"
    assert auth.get_access_token(session) == "fresh-token"
    assert apps[0].silent_scopes == GRAPH_SCOPES
    assert session.token_cache == "old-cache"  # serialize() returns the stored data, now saved


def test_get_access_token_none_when_signed_out_or_no_account():
    auth, _ = _auth(token_result={"access_token": "t"}, accounts=[])
    session = SessionStore().create()
    assert auth.get_access_token(session) is None  # no user
    session.user, session.token_cache = {"name": "A"}, "cache"
    assert auth.get_access_token(session) is None  # MSAL has no account

    auth2, _ = _auth(token_result={"error": "interaction_required"})
    assert auth2.get_access_token(session) is None
