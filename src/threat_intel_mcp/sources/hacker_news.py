"""Hacker News search by Algolia, the search linked from the site itself. https://hn.algolia.com/api"""

from ..sanitize import html_to_text
from .base import Context, Source, SourceResult
from .community import Post, parse_date, since, to_result

URL = "https://hn.algolia.com/api/v1/search_by_date"


class HackerNews(Source):
    name = "Hacker News"
    key = "hacker_news"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        params = {
            "query": f'"{cve_id}"',
            "tags": "(story,comment)",
            "numericFilters": f"created_at_i>{int(since(ctx.days).timestamp())}",
            "hitsPerPage": "50",
        }
        page = await ctx.http.get(URL, params=params)
        posts = [
            Post(
                text="\n".join(
                    html_to_text(hit[k]) for k in ("title", "url", "story_text", "comment_text") if hit.get(k)
                ),
                author=hit.get("author"),
                published=parse_date(hit.get("created_at")),
                url=f"https://news.ycombinator.com/item?id={hit['objectID']}",
                url_derived=True,
            )
            for hit in page.json()["hits"]
            if str(hit["objectID"]).isdigit()
        ]
        return to_result(self.name, page, cve_id, ctx.days, posts)
