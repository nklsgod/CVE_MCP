"""Bluesky public AppView, method app.bsky.feed.searchPosts. Works without a login."""

import re

from .base import Context, Source, SourceResult
from .community import Post, parse_date, since, to_result

URL = "https://api.bsky.app/xrpc/app.bsky.feed.searchPosts"
_AT_URI = re.compile(r"at://(did:[a-z]+:[\w.:-]+)/app\.bsky\.feed\.post/([\w-]+)", re.ASCII)


def _link(uri: str) -> str | None:
    match = _AT_URI.fullmatch(uri)
    return f"https://bsky.app/profile/{match[1]}/post/{match[2]}" if match else None


class Bluesky(Source):
    name = "Bluesky"
    key = "bluesky"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        params = {
            "q": f'"{cve_id}"',
            "sort": "latest",
            "since": since(ctx.days).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "limit": "50",
        }
        page = await ctx.http.get(URL, params=params)
        posts = []
        for entry in page.json()["posts"]:
            # Users can ask apps not to show their posts to people who are not logged in.
            labels = [label.get("val") for label in entry["author"].get("labels") or []]
            if "!no-unauthenticated" in labels:
                continue
            posts.append(
                Post(
                    text=entry["record"].get("text", ""),
                    author=entry["author"].get("handle"),
                    published=parse_date(entry.get("indexedAt")),
                    url=_link(entry["uri"]),
                    url_derived=True,
                )
            )
        return to_result(self.name, page, cve_id, ctx.days, posts)
