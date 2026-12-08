"""Turn untrusted HTML into inert data. Nothing here executes or fetches anything."""
from __future__ import annotations

from html.parser import HTMLParser

_SKIP_TAGS = {"script", "style", "head", "title"}


def _same_address(shown: str, target: str) -> bool:
    return shown.strip().rstrip("/").lower() == target.strip().rstrip("/").lower()


class _Extractor(HTMLParser):
    def __init__(self, annotate_links: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.annotate_links = annotate_links
        self.text_parts: list[str] = []
        self.links: list[tuple[str, str]] = []  # (href, anchor text)
        self._skip_depth = 0
        self._current_href: str | None = None
        self._current_anchor: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
        elif tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._current_href = href.strip()
                self._current_anchor = []
        elif tag in {"br", "p", "div", "tr", "li"}:
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "a" and self._current_href is not None:
            anchor = "".join(self._current_anchor).strip()
            self.links.append((self._current_href, anchor))
            href = self._current_href
            if self.annotate_links and href.lower().startswith(("http://", "https://")) and not _same_address(anchor, href):
                # Show where the link really goes, next to the words that are displayed for it.
                self.text_parts.append(f" [link goes to {href}]")
            self._current_href = None
            self._current_anchor = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        self.text_parts.append(data)
        if self._current_href is not None:
            self._current_anchor.append(data)


def _run(html: str, annotate_links: bool = False) -> _Extractor:
    parser = _Extractor(annotate_links)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed HTML must never crash analysis
        pass
    return parser


def html_to_text(html: str, annotate_links: bool = False) -> str:
    """Inert text from HTML. With annotate_links, each link whose destination differs from its
    displayed words is followed by "[link goes to ...]". Used for display only, never for analysis."""
    return "".join(_run(html, annotate_links).text_parts).strip()


def extract_html_links(html: str) -> list[tuple[str, str]]:
    """Return (href, anchor_text) pairs from an HTML body."""
    return _run(html).links
