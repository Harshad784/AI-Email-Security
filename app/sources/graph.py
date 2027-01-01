"""Read-only access to a user's Outlook inbox through Microsoft Graph.

- Only GET requests are made. Nothing is written, moved, deleted, or sent.
- The access token is sent only to the configured Graph host, including when following paging links.
- Response bodies are never logged: they contain the user's mail.
"""
from __future__ import annotations

import logging
import re
from urllib.parse import quote, urlsplit

import requests

from app.parsing.message import Message

logger = logging.getLogger(__name__)

DEFAULT_BASE_URL = "https://graph.microsoft.com/v1.0"
PAGE_SIZE = 50
# Graph well-known folder names for the folders the app may read.
FOLDERS = {"inbox": "inbox", "junk": "junkemail"}
SELECT_FIELDS = (
    "id,subject,from,sender,toRecipients,replyTo,receivedDateTime,"
    "internetMessageId,hasAttachments,body,internetMessageHeaders"
)


class GraphError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class GraphUnauthorized(GraphError):
    """The access token was rejected or has expired. The user must sign in again."""


class GraphThrottled(GraphError):
    def __init__(self, retry_after: int):
        super().__init__("Microsoft Graph is rate limiting requests", 429)
        self.retry_after = retry_after


class GraphClient:
    def __init__(
        self,
        access_token: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        session=None,
        timeout: float = 15.0,
    ):
        self._token = access_token
        self._base = base_url.rstrip("/")
        self._session = session or requests.Session()
        self._timeout = timeout

    def _same_origin(self, url: str) -> bool:
        a, b = urlsplit(url), urlsplit(self._base)
        return (a.scheme, a.netloc) == (b.scheme, b.netloc)

    def _get_json(self, url: str) -> dict:
        if not self._same_origin(url):
            raise GraphError("Refusing to send credentials to a different host")
        response = self._session.get(
            url,
            headers={"Authorization": f"Bearer {self._token}", "Accept": "application/json"},
            timeout=self._timeout,
        )
        status = response.status_code
        if status == 401:
            raise GraphUnauthorized("Access token rejected", 401)
        if status == 429:
            try:
                retry_after = int(response.headers.get("Retry-After", 5))
            except (TypeError, ValueError):
                retry_after = 5
            raise GraphThrottled(retry_after)
        if status >= 400:
            raise GraphError(f"Microsoft Graph returned HTTP {status}", status)
        try:
            return response.json()
        except ValueError as exc:
            raise GraphError("Microsoft Graph returned an unreadable response", status) from exc

    def list_inbox(self, limit: int = 25) -> list[dict]:
        """Newest inbox messages first. Follows paging links until `limit` is reached."""
        return self.list_folder("inbox", limit)

    def list_folder(self, folder: str, limit: int = 25, offset: int = 0) -> list[dict]:
        if folder not in FOLDERS:
            raise ValueError(f"folder must be one of {', '.join(FOLDERS)}")
        limit, offset = max(1, limit), max(0, int(offset))
        url: str | None = (
            f"{self._base}/me/mailFolders/{FOLDERS[folder]}/messages"
            f"?$top={min(limit, PAGE_SIZE)}&$select={SELECT_FIELDS}"
            "&$orderby=receivedDateTime%20desc"
            + (f"&$skip={offset}" if offset else "")
        )
        items: list[dict] = []
        while url and len(items) < limit:
            data = self._get_json(url)
            items.extend(data.get("value") or [])
            url = data.get("@odata.nextLink")
        return items[:limit]

    def get_message(self, message_id: str) -> dict:
        quoted = quote(message_id, safe="")
        return self._get_json(f"{self._base}/me/messages/{quoted}?$select={SELECT_FIELDS}")


def _clean_name(name: str) -> str:
    return re.sub(r'[\r\n"]+', " ", name).strip()


def _format_address(entry: dict | None) -> str:
    details = (entry or {}).get("emailAddress") or {}
    address = (details.get("address") or "").strip()
    if not address:
        return ""
    name = _clean_name(details.get("name") or "")
    if name and name.lower() != address.lower():
        return f'"{name}" <{address}>'
    return address


def _headers_by_name(item: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for header in item.get("internetMessageHeaders") or []:
        name = (header.get("name") or "").lower()
        if name:
            out.setdefault(name, []).append(header.get("value") or "")
    return out


def graph_to_message(item: dict) -> Message:
    """Convert one Graph message resource into the common Message format."""
    headers = _headers_by_name(item)
    body = item.get("body") or {}
    content = body.get("content") or ""
    is_html = (body.get("contentType") or "").lower() == "html"

    reply_to = ", ".join(a for a in (_format_address(r) for r in item.get("replyTo") or []) if a)
    if not reply_to and headers.get("reply-to"):
        reply_to = headers["reply-to"][0].strip()

    return_path = (headers.get("return-path") or [""])[0].strip()
    sender = item.get("from") or item.get("sender")

    return Message(
        source="graph",
        message_id=item.get("internetMessageId") or item.get("id") or "",
        from_raw=_format_address(sender),
        to=", ".join(a for a in (_format_address(r) for r in item.get("toRecipients") or []) if a),
        reply_to=reply_to,
        return_path=return_path,
        subject=item.get("subject") or "",
        date=item.get("receivedDateTime") or "",
        auth_results="; ".join(v.strip() for v in headers.get("authentication-results", [])),
        text_body="" if is_html else content.strip(),
        html_body=content.strip() if is_html else "",
        source_id=item.get("id") or "",
        has_attachments=bool(item.get("hasAttachments")),
    )


class GraphSource:
    """MailSource backed by a signed-in user's Outlook inbox."""

    def __init__(self, client: GraphClient):
        self._client = client

    def fetch(self, limit: int, folder: str = "inbox", offset: int = 0) -> list[Message]:
        if folder == "inbox" and offset == 0:
            items = self._client.list_inbox(limit)
        else:
            items = self._client.list_folder(folder, limit, offset)
        return [graph_to_message(item) for item in items]

    def fetch_one(self, message_id: str) -> Message:
        return graph_to_message(self._client.get_message(message_id))
