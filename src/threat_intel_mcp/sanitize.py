"""Cleaning of untrusted text fetched from external sources."""

import json
import re
import unicodedata
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

EXCERPT_LIMIT = 2000
VALUE_LIMIT = 300
URL_LIMIT = 500
# Longer inputs are cut before any processing, so crafted text cannot block the server.
INPUT_LIMIT = 300_000


def strip_invisible(text: str) -> str:
    """Drop characters that can hide instructions from a human reader.

    Category C covers control characters, zero-width and bidi formatting, and Unicode tags.
    """
    return "".join(c for c in text if c in "\n\t" or not unicodedata.category(c).startswith("C"))


def clean_text(text: Any, limit: int = EXCERPT_LIMIT) -> tuple[str, bool]:
    """Clean plain text and return (text, was_truncated).

    Markup is kept on purpose: in plain-text sources "<script>" or "<= 2.14" is content.
    """
    raw = str(text)
    lines = strip_invisible(raw[:INPUT_LIMIT].replace("\r\n", "\n")).split("\n")
    cleaned = "\n".join(" ".join(line.split()) for line in lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned, len(raw) > INPUT_LIMIT
    return cleaned[:limit].rstrip(), True


class _TextOnly(HTMLParser):
    SKIP = {"script", "style", "template", "noscript", "iframe", "object", "svg"}
    BLOCK = {"p", "br", "li", "div", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "ul", "ol", "table"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skipping: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.SKIP:
            self._skipping.append(tag)
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._skipping:
            del self._skipping[self._skipping.index(tag) :]
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skipping:
            self.parts.append(data)


def html_to_text(html: Any) -> str:
    """Reduce HTML to its text. Scripts, styles, comments and attributes are dropped."""
    parser = _TextOnly()
    parser.feed(str(html)[:INPUT_LIMIT])
    parser.close()
    return "".join(parser.parts)


def excerpt_around(text: str, needle: str, limit: int) -> str:
    """Cut a long text to the part around the first mention of `needle`."""
    position = text.lower().find(needle.lower())
    if position < limit // 2:
        return text
    return "[...] " + text[position - limit // 2 :]


def mentions(text: str, cve_id: str) -> bool:
    """Whether the exact CVE ID occurs, so CVE-2021-4422 does not match CVE-2021-44228."""
    return re.search(rf"(?<![\w-]){re.escape(cve_id)}(?!\d)", text, re.IGNORECASE) is not None


def clean_value(value: Any, limit: int = VALUE_LIMIT) -> Any:
    """Recursively clean the strings inside a structured value."""
    if isinstance(value, str):
        text, truncated = clean_text(value, limit)
        return text + " [truncated]" if truncated else text
    if isinstance(value, dict):
        return {clean_text(k, 100)[0]: clean_value(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_value(v, limit) for v in value]
    return value


def json_excerpt(value: Any) -> str:
    """Quote selected fields of a JSON source with their original names and values."""
    return json.dumps(value, ensure_ascii=False)


def clean_url(url: Any) -> str | None:
    """Return a harmless http(s) URL named by a source, or None."""
    if not isinstance(url, str) or len(url) > URL_LIMIT or re.search(r"[\s<>\"'`\\]", url):
        return None
    if url != strip_invisible(url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return url if parts.scheme in ("http", "https") and parts.hostname else None
