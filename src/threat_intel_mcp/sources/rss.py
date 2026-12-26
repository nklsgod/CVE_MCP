"""Security blogs by RSS or Atom. Each feed is its own source, so one broken feed stays isolated."""

import asyncio
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

from ..http import SourceError
from ..sanitize import html_to_text
from ..settings import Feed
from .base import Context, Source, SourceResult
from .community import Post, parse_date, to_result

MAX_ENTRIES = 200


def _local(element: Element) -> str:
    return str(element.tag).rpartition("}")[2].lower()


def _date(value: str) -> datetime | None:
    try:
        date = parsedate_to_datetime(value)
    except (ValueError, TypeError):
        return parse_date(value)
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def parse_feed(body: bytes) -> list[Post]:
    try:
        # Rejects DTDs and entities, which would allow XXE and expansion bombs.
        root = fromstring(body, forbid_dtd=True)
    except (ParseError, DefusedXmlException, ValueError, LookupError) as exc:
        raise SourceError(f"invalid feed ({type(exc).__name__})") from exc
    posts = []
    entries = [e for e in root.iter() if _local(e) in ("item", "entry")]
    for entry in entries[:MAX_ENTRIES]:
        text: dict[str, str] = {}
        link = None
        for child in entry:
            name = _local(child)
            if name == "link" and link is None and child.get("rel", "alternate") == "alternate":
                link = child.get("href") or (child.text or "").strip()
            elif name == "author":
                text.setdefault(name, "".join(child.itertext()).strip())
            else:
                text.setdefault(name, "".join(child.itertext()))
        published = text.get("pubdate") or text.get("published") or text.get("date") or text.get("updated")
        parts = [text.get("title"), text.get("description") or text.get("summary")]
        parts.append(text.get("encoded") or text.get("content"))
        posts.append(
            Post(
                text="\n\n".join(html_to_text(p) for p in parts if p),
                author=text.get("creator") or text.get("author") or None,
                published=_date(published) if published else None,
                url=link,
            )
        )
    return posts


class RssFeed(Source):
    key = "rss"

    def __init__(self, feed: Feed):
        self.feed = feed
        self.name = f"RSS: {feed.name}"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(self.feed.url)
        posts = await asyncio.to_thread(parse_feed, page.body)
        return to_result(self.name, page, cve_id, ctx.days, posts, trust=self.feed.trust)
