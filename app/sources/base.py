from __future__ import annotations

from typing import Protocol

from app.parsing.message import Message


class MailSource(Protocol):
    """Anything that can supply messages in the common format (Outlook, uploads, fixtures)."""

    def fetch(self, limit: int) -> list[Message]: ...
