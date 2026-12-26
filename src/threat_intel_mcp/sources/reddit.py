"""Reddit Data API. Off by default: Reddit requires an approved application.

Only tested against mocked responses.
"""

import base64
from datetime import UTC, datetime

from ..settings import Settings
from .base import Context, Source, SourceResult
from .community import Post, to_result

TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
URL = "https://oauth.reddit.com/search"


class Reddit(Source):
    name = "Reddit"
    key = "reddit"

    def skip_reason(self, settings: Settings) -> str | None:
        if settings.reddit_client_id and settings.reddit_client_secret:
            return None
        return "REDDIT_CLIENT_ID and REDDIT_CLIENT_SECRET are not set"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        pair = f"{ctx.settings.reddit_client_id}:{ctx.settings.reddit_client_secret}"
        basic = base64.b64encode(pair.encode()).decode()
        login = await ctx.http.post_form(
            TOKEN_URL, {"grant_type": "client_credentials"}, {"Authorization": f"Basic {basic}"}
        )
        page = await ctx.http.get(
            URL,
            params={"q": f'"{cve_id}"', "sort": "new", "t": "year", "limit": "50", "raw_json": "1"},
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )
        posts = []
        for child in page.json()["data"]["children"]:
            post = child["data"]
            posts.append(
                Post(
                    text=f"{post.get('title', '')}\n{post.get('selftext', '')}",
                    author=post.get("author"),
                    published=datetime.fromtimestamp(post["created_utc"], UTC),
                    url=f"https://www.reddit.com{post['permalink']}",
                    url_derived=True,
                )
            )
        return to_result(self.name, page, cve_id, ctx.days, posts)
