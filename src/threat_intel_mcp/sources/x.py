"""X recent search. Off by default, because X bills every post that is read.

https://docs.x.com/x-api/posts/search-recent-posts
"""

from ..settings import Settings
from .base import Context, Source, SourceResult
from .community import Post, parse_date, to_result

URL = "https://api.x.com/2/tweets/search/recent"


class X(Source):
    name = "X"
    key = "x"

    def skip_reason(self, settings: Settings) -> str | None:
        return None if settings.x_bearer_token else "X_BEARER_TOKEN is not set"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        limit = ctx.settings.config.x_max_posts
        # One page only. No date in the URL, so repeated questions are served from the cache for free.
        params = {
            "query": f'"{cve_id}" -is:retweet',
            "max_results": str(limit),
            "tweet.fields": "created_at,author_id",
        }
        headers = {"Authorization": f"Bearer {ctx.settings.x_bearer_token}"}
        page = await ctx.http.get(URL, params=params, headers=headers, ttl=12 * 3600)
        posts = [
            Post(
                text=post["text"],
                author=f"user ID {post.get('author_id')}",
                published=parse_date(post.get("created_at")),
                url=f"https://x.com/i/web/status/{post['id']}",
                url_derived=True,
            )
            for post in (page.json().get("data") or [])[:limit]
            if post["id"].isdigit()
        ]
        # The endpoint only covers the last 7 days.
        return to_result(self.name, page, cve_id, min(ctx.days, 7), posts)
