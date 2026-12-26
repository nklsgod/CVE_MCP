"""Shared handling of community posts."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from ..http import Fetched
from ..models import Trust
from ..sanitize import clean_text, excerpt_around, mentions
from .base import SourceResult

MAX_POSTS = 8
POST_LIMIT = 500


@dataclass
class Post:
    text: str
    author: str | None
    published: datetime | None
    url: Any
    url_derived: bool = False


def since(days: int) -> datetime:
    """Start of the search window. Midnight keeps the request URL stable, so the cache works."""
    now = datetime.now(UTC)
    return now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days)


def parse_date(value: Any) -> datetime | None:
    try:
        date = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def to_result(
    source: str, page: Fetched, cve_id: str, days: int, posts: Iterable[Post], trust: Trust = "C"
) -> SourceResult:
    """Keep recent posts that name the exact CVE, newest first."""
    oldest = datetime.min.replace(tzinfo=UTC)
    hits = [
        p for p in posts if mentions(p.text, cve_id) and (p.published is None or p.published >= since(days))
    ]
    hits.sort(key=lambda p: p.published or oldest, reverse=True)
    result = SourceResult(has_record=bool(hits))
    for post in hits[:MAX_POSTS]:
        text = excerpt_around(clean_text(post.text, 200_000)[0], cve_id, POST_LIMIT)
        item = result.item(
            source,
            page,
            text,
            trust=trust,
            author=post.author,
            published=post.published.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if post.published else None,
            limit=POST_LIMIT,
            item_url=post.url,
            item_url_derived=post.url_derived,
        )
        item.truncated = item.truncated or text.startswith("[...] ")
    if hits:
        value = {"source": source, "shown": len(result.items), "found": len(hits), "days": days}
        result.add_all("community_posts", value, result.items)
    return result
