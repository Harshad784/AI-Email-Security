"""Synthetic Microsoft Graph responses. No real mail. Hosts are reserved example domains."""
import copy

BASE = "https://graph.microsoft.com/v1.0"
NEXT_LINK = f"{BASE}/me/mailFolders/inbox/messages?$skiptoken=page2"

PHISH = {
    "id": "AAMkAGI2-phish-1=",
    "subject": "URGENT: Your account will be suspended",
    "receivedDateTime": "2026-11-20T09:00:00Z",
    "internetMessageId": "<phish-graph-001@example.test>",
    "hasAttachments": False,
    "from": {"emailAddress": {"name": "PayPal Support", "address": "support@paypa1-secure.xyz"}},
    "sender": {"emailAddress": {"name": "PayPal Support", "address": "support@paypa1-secure.xyz"}},
    "toRecipients": [{"emailAddress": {"name": "Customer", "address": "customer@example.com"}}],
    "replyTo": [{"emailAddress": {"name": "", "address": "helpdesk.recovery@gmail.com"}}],
    "body": {
        "contentType": "html",
        "content": (
            "<html><body><p>Dear customer,</p>"
            "<p>Your account will be suspended within 24 hours. Verify your account now.</p>"
            '<p><a href="http://198.51.100.7/paypal/login">https://www.paypal.com/verify</a></p>'
            "</body></html>"
        ),
    },
    "internetMessageHeaders": [
        {"name": "Return-Path", "value": "<bounce@mailer.badhost.example>"},
        {
            "name": "Authentication-Results",
            "value": "mx.example.com; spf=fail smtp.mailfrom=paypa1-secure.xyz; dkim=none; dmarc=fail",
        },
    ],
}

HAM = {
    "id": "AAMkAGI2-ham-1=",
    "subject": "Weekly planning meeting",
    "receivedDateTime": "2026-11-20T08:30:00Z",
    "internetMessageId": "<ham-graph-001@example.test>",
    "hasAttachments": False,
    "from": {"emailAddress": {"name": "Alice Smith", "address": "alice@example.com"}},
    "toRecipients": [{"emailAddress": {"name": "Team", "address": "team@example.com"}}],
    "replyTo": [],
    "body": {
        "contentType": "text",
        "content": "Hi team, the weekly planning meeting is tomorrow at 10:00 in room 4.\nThanks, Alice",
    },
    "internetMessageHeaders": [
        {"name": "Return-Path", "value": "<alice@example.com>"},
        {"name": "Authentication-Results", "value": "mx.example.com; spf=pass; dkim=pass; dmarc=pass"},
    ],
}

WITH_ATTACHMENT = {
    "id": "AAMkAGI2-att-1=",
    "subject": "Invoice for November",
    "receivedDateTime": "2026-11-19T10:00:00Z",
    "internetMessageId": "<att-graph-001@example.test>",
    "hasAttachments": True,
    "from": {"emailAddress": {"name": "Bob Jones", "address": "bob@example.org"}},
    "toRecipients": [{"emailAddress": {"name": "Finance", "address": "finance@example.com"}}],
    "body": {
        "contentType": "html",
        "content": '<p>Please see the <a href="https://www.example.org/report">report</a>.</p>',
    },
}


def page(items, next_link=None):
    data = {"value": copy.deepcopy(items)}
    if next_link:
        data["@odata.nextLink"] = next_link
    return data


class FakeResponse:
    def __init__(self, status=200, data=None, headers=None):
        self.status_code = status
        self._data = data if data is not None else {}
        self.headers = headers or {}

    def json(self):
        if self._data is ValueError:
            raise ValueError("not json")
        return self._data


class FakeSession:
    """Stands in for requests.Session. `routes` maps a URL substring to a FakeResponse."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []  # (url, headers)

    def get(self, url, headers=None, timeout=None):
        self.calls.append((url, dict(headers or {})))
        for needle, response in self.routes:
            if needle in url:
                return response
        return FakeResponse(404, {})
