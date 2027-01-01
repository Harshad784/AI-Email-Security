from app.pipeline import analyze_message, preview_text
from app.sources import (
    GraphClient,
    GraphError,
    GraphSource,
    GraphThrottled,
    GraphUnauthorized,
    graph_to_message,
)
from tests.graph_fixtures import (
    BASE,
    HAM,
    NEXT_LINK,
    PHISH,
    WITH_ATTACHMENT,
    FakeResponse,
    FakeSession,
    page,
)


def _client(routes, **kwargs):
    session = FakeSession(routes)
    return GraphClient("test-token", session=session, **kwargs), session


def test_convert_phishing_message_fields():
    msg = graph_to_message(PHISH)
    assert msg.source == "graph" and msg.source_id == PHISH["id"]
    assert msg.from_raw == '"PayPal Support" <support@paypa1-secure.xyz>'
    assert msg.reply_to == "helpdesk.recovery@gmail.com"
    assert msg.return_path == "<bounce@mailer.badhost.example>"
    assert "spf=fail" in msg.auth_results and "dmarc=fail" in msg.auth_results
    assert msg.html_body and not msg.text_body
    assert msg.message_id == "<phish-graph-001@example.test>"


def test_convert_text_message_and_attachment_flag():
    ham = graph_to_message(HAM)
    assert ham.text_body.startswith("Hi team") and not ham.html_body
    assert ham.has_attachments is False
    assert graph_to_message(WITH_ATTACHMENT).has_attachments is True


def test_convert_tolerates_missing_fields():
    msg = graph_to_message({"id": "x"})
    assert msg.subject == "" and msg.from_raw == "" and msg.source_id == "x"


def test_display_name_cannot_inject_header_lines_or_quotes():
    item = {"from": {"emailAddress": {"name": 'Evil"\r\nBcc: a@b.c', "address": "e@example.com"}}}
    msg = graph_to_message(item)
    assert "\r" not in msg.from_raw and "\n" not in msg.from_raw
    assert msg.from_raw.endswith("<e@example.com>")


def test_graph_phishing_message_is_analyzed_as_phishing():
    result = analyze_message(graph_to_message(PHISH))
    assert result["label"] == "phishing"
    flags = {f for link in result["links"] for f in link["flags"]}
    assert {"ip_host", "href_mismatch"} <= flags
    assert {"spf_fail", "dmarc_fail", "reply_to_mismatch"} <= set(result["sender"]["flags"])


def test_graph_normal_message_is_legitimate():
    result = analyze_message(graph_to_message(HAM))
    assert result["label"] == "legitimate" and result["uncertain"] is False


def test_list_inbox_follows_paging_and_respects_limit():
    client, session = _client(
        [("skiptoken=page2", FakeResponse(200, page([WITH_ATTACHMENT]))),
         ("mailFolders/inbox/messages", FakeResponse(200, page([PHISH, HAM], NEXT_LINK)))]
    )
    assert [m["id"] for m in client.list_inbox(limit=3)] == [PHISH["id"], HAM["id"], WITH_ATTACHMENT["id"]]
    assert len(session.calls) == 2
    assert len(client.list_inbox(limit=1)) == 1


def test_requests_are_read_only_authenticated_and_select_needed_fields():
    client, session = _client([("messages", FakeResponse(200, page([HAM])))])
    client.list_inbox(limit=10)
    url, headers = session.calls[0]
    assert headers["Authorization"] == "Bearer test-token"
    assert "/me/mailFolders/inbox/messages" in url
    assert "$select=" in url and "body" in url and "internetMessageHeaders" in url
    assert "$top=10" in url


def test_token_is_never_sent_to_another_host():
    evil = "https://evil.example.net/steal"
    client, session = _client([("messages", FakeResponse(200, page([HAM], evil)))])
    try:
        client.list_inbox(limit=5)
    except GraphError as exc:
        assert "different host" in str(exc)
    else:
        raise AssertionError("expected GraphError")
    assert all("evil.example.net" not in url for url, _ in session.calls)


def test_error_mapping():
    cases = [(401, GraphUnauthorized), (500, GraphError), (403, GraphError)]
    for status, expected in cases:
        client, _ = _client([("messages", FakeResponse(status, {}))])
        try:
            client.list_inbox()
        except GraphError as exc:
            assert type(exc) is expected, (status, type(exc))
            assert exc.status == status
        else:
            raise AssertionError(f"expected error for {status}")


def test_throttling_exposes_retry_after():
    client, _ = _client([("messages", FakeResponse(429, {}, {"Retry-After": "7"}))])
    try:
        client.list_inbox()
    except GraphThrottled as exc:
        assert exc.retry_after == 7 and exc.status == 429
    else:
        raise AssertionError("expected GraphThrottled")


def test_unreadable_json_is_a_graph_error():
    client, _ = _client([("messages", FakeResponse(200, ValueError))])
    try:
        client.list_inbox()
    except GraphError:
        pass
    else:
        raise AssertionError("expected GraphError")


def test_get_message_quotes_the_id():
    client, session = _client([("/me/messages/", FakeResponse(200, PHISH))])
    client.get_message("AAMk/../evil=")
    assert "/me/messages/AAMk%2F..%2Fevil%3D" in session.calls[0][0]


def test_graph_source_returns_common_messages():
    client, _ = _client([("messages", FakeResponse(200, page([PHISH, HAM])))])
    messages = GraphSource(client).fetch(10)
    assert [m.source for m in messages] == ["graph", "graph"]
    assert messages[0].source_id == PHISH["id"]


def test_custom_base_url_is_used():
    base = "https://graph.example.test/v1.0"
    session = FakeSession([("messages", FakeResponse(200, page([HAM])))])
    GraphClient("t", base_url=base, session=session).list_inbox(1)
    assert session.calls[0][0].startswith(base)
    assert BASE not in session.calls[0][0]


def test_preview_is_short_and_defanged():
    text = preview_text(graph_to_message(PHISH))
    assert "https://" not in text and "http://" not in text
    assert "hxxps://www[.]paypal[.]com/verify" in text
    assert len(preview_text(graph_to_message(HAM), length=20)) <= 20


def test_junk_folder_uses_the_well_known_folder_name():
    client, session = _client([("messages", FakeResponse(200, page([HAM])))])
    client.list_folder("junk", limit=5)
    assert "/me/mailFolders/junkemail/messages" in session.calls[0][0]
    client.list_inbox(limit=5)
    assert "/me/mailFolders/inbox/messages" in session.calls[1][0]


def test_only_known_folders_can_be_read():
    client, session = _client([("messages", FakeResponse(200, page([HAM])))])
    for bad in ("sent", "drafts", "../inbox", ""):
        try:
            client.list_folder(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad!r}")
    assert session.calls == []  # nothing was requested


def test_graph_source_picks_the_folder():
    calls = []

    class Recorder:
        def list_inbox(self, limit):
            calls.append(("inbox", limit))
            return [HAM]

        def list_folder(self, folder, limit, offset=0):
            calls.append((folder, limit))
            return [PHISH]

    source = GraphSource(Recorder())
    assert source.fetch(3)[0].source_id == HAM["id"]
    assert source.fetch(4, "junk")[0].source_id == PHISH["id"]
    assert calls == [("inbox", 3), ("junk", 4)]


def test_offset_skips_the_emails_already_loaded():
    client, session = _client([("messages", FakeResponse(200, page([HAM])))])
    client.list_folder("inbox", limit=5, offset=10)
    assert "&$skip=10" in session.calls[0][0] and "$top=5" in session.calls[0][0]
    client.list_folder("inbox", limit=5)
    assert "$skip" not in session.calls[1][0]  # the first page asks for no skip


def test_graph_source_passes_the_offset_on_and_keeps_the_plain_inbox_call_for_the_first_page():
    calls = []

    class Recorder:
        def list_inbox(self, limit):
            calls.append(("list_inbox", limit))
            return [HAM]

        def list_folder(self, folder, limit, offset=0):
            calls.append((folder, limit, offset))
            return [PHISH]

    source = GraphSource(Recorder())
    source.fetch(5)
    source.fetch(5, "inbox", 5)
    source.fetch(5, "junk", 10)
    assert calls == [("list_inbox", 5), ("inbox", 5, 5), ("junk", 5, 10)]
