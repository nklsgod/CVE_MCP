"""Cleaning of untrusted text fetched from external sources."""

import json
import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit

EXCERPT_LIMIT = 2000
VALUE_LIMIT = 300
URL_LIMIT = 500


def strip_invisible(text: str) -> str:
    """Drop characters that can hide instructions from a human reader.

    Category C covers control characters, zero-width and bidi formatting, and Unicode tags.
    """
    return "".join(c for c in text if c in "\n\t" or not unicodedata.category(c).startswith("C"))


def clean_text(text: Any, limit: int = EXCERPT_LIMIT) -> tuple[str, bool]:
    """Clean plain text and return (text, was_truncated).

    Markup is kept on purpose: in plain-text sources "<script>" or "<= 2.14" is content.
    """
    cleaned = strip_invisible(str(text).replace("\r\n", "\n"))
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\s*\n\s*\n\s*", "\n\n", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned, False
    return cleaned[:limit].rstrip(), True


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
