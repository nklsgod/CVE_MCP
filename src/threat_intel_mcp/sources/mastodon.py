"""Mastodon search on one instance. Posts can only be searched with a user token (scope read:search).

https://docs.joinmastodon.org/methods/search/
"""

from ..sanitize import html_to_text
from ..settings import Settings
from .base import Context, Source, SourceResult
from .community import Post, parse_date, to_result


class Mastodon(Source):
    name = "Mastodon"
    key = "mastodon"

    def skip_reason(self, settings: Settings) -> str | None:
        return None if settings.mastodon_token else "MASTODON_TOKEN is not set"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(
            f"https://{ctx.settings.config.mastodon_instance}/api/v2/search",
            params={"q": f'"{cve_id}"', "type": "statuses", "limit": "40"},
            headers={"Authorization": f"Bearer {ctx.settings.mastodon_token}"},
        )
        posts = [
            Post(
                text=html_to_text(status.get("content", "")),
                author=status["account"].get("acct"),
                published=parse_date(status.get("created_at")),
                url=status.get("url"),
            )
            for status in page.json()["statuses"]
            # The token's owner may see private posts. Those must not leave the account.
            if status.get("visibility") == "public"
        ]
        return to_result(self.name, page, cve_id, ctx.days, posts)
