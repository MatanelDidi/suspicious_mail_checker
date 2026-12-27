"""Find URLs in plain-text and HTML bodies.

This module only reads strings. It never resolves, fetches or follows a URL.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

from emailcheck.models import FoundUrl

# A bare URL in text: an explicit http(s) scheme, or a "www." host.
_TEXT_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'`]+", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?'\"*"
_CLOSERS = {")": "(", "]": "[", "}": "{", ">": "<"}

# Long data: URIs and the like would bloat results; the prefix is enough.
MAX_URL_LENGTH = 2048


def _clean_text_url(url: str) -> str:
    """Strip punctuation that ends a sentence rather than the URL."""
    while url:
        last = url[-1]
        if last in _TRAILING_PUNCT:
            url = url[:-1]
        elif last in _CLOSERS and url.count(last) > url.count(_CLOSERS[last]):
            # "(see https://x.example/a)" -> drop the unbalanced ")"
            url = url[:-1]
        else:
            break
    return url


def find_text_urls(text: str, source: str = "text") -> list[FoundUrl]:
    found = []
    for match in _TEXT_URL_RE.finditer(text):
        url = _clean_text_url(match.group(0))
        if url:
            found.append(FoundUrl(url=url[:MAX_URL_LENGTH], source=source))
    return found


# tag -> (attribute, source label)
_URL_ATTRIBUTES: dict[str, tuple[str, str]] = {
    "a": ("href", "html_href"),
    "area": ("href", "html_href"),
    "form": ("action", "html_form"),
    "img": ("src", "html_src"),
    "iframe": ("src", "html_src"),
    "frame": ("src", "html_src"),
    "script": ("src", "html_src"),
    "embed": ("src", "html_src"),
    "source": ("src", "html_src"),
}


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[FoundUrl] = []
        self._text_chunks: list[str] = []
        # Stack of open <a> links: (href, collected visible text)
        self._open_links: list[tuple[str, list[str]]] = []
        self._skip_depth = 0  # inside <script>/<style>

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style"):
            self._skip_depth += 1
        spec = _URL_ATTRIBUTES.get(tag)
        if spec is None:
            return
        attr_name, source = spec
        value = next((v for k, v in attrs if k == attr_name and v), None)
        if value is None:
            return
        value = value.strip()[:MAX_URL_LENGTH]
        if not value:
            return
        if tag == "a":
            # Record when the link closes, so we know its visible text.
            self._open_links.append((value, []))
        else:
            self.urls.append(FoundUrl(url=value, source=source))

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "a" and self._open_links:
            self._close_link()

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        self._text_chunks.append(data)
        for _, chunks in self._open_links:
            chunks.append(data)

    def _close_link(self) -> None:
        href, chunks = self._open_links.pop()
        text = " ".join("".join(chunks).split()) or None
        self.urls.append(FoundUrl(url=href, source="html_href", display_text=text))

    def finish(self) -> list[FoundUrl]:
        self.close()
        while self._open_links:  # unclosed <a> tags in broken HTML
            self._close_link()
        visible_text = " ".join(self._text_chunks)
        return self.urls + find_text_urls(visible_text, source="html_text")


def find_html_urls(html: str) -> list[FoundUrl]:
    collector = _LinkCollector()
    try:
        collector.feed(html)
    except Exception:  # noqa: BLE001 - hostile HTML must not stop parsing
        pass
    return collector.finish()


def dedupe(urls: list[FoundUrl]) -> list[FoundUrl]:
    """Drop exact duplicates, keep first-seen order."""
    seen: set[FoundUrl] = set()
    unique = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique
