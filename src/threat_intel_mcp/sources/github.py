"""GitHub repository search. Metadata only: no code, no clone URLs."""

from ..sanitize import json_excerpt, mentions
from .base import Context, Source, SourceResult

URL = "https://api.github.com/search/repositories"
MAX_REPOSITORIES = 8


class GitHub(Source):
    name = "GitHub"
    key = "github"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        headers = {"Accept": "application/vnd.github+json"}
        if ctx.settings.github_token:
            headers["Authorization"] = f"Bearer {ctx.settings.github_token}"
        params = {"q": f"{cve_id} in:name,description,topics", "sort": "stars", "per_page": "20"}
        page = await ctx.http.get(URL, params=params, headers=headers)
        data = page.json()
        result = SourceResult(has_record=False)
        for repo in data["items"]:
            text = " ".join([repo["full_name"], repo.get("description") or "", *(repo.get("topics") or [])])
            if not mentions(text, cve_id) or len(result.items) >= MAX_REPOSITORIES:
                continue
            keys = ("full_name", "description", "stargazers_count", "created_at", "pushed_at", "archived")
            result.item(
                self.name,
                page,
                json_excerpt({k: repo.get(k) for k in keys}),
                trust="C",
                author=repo["owner"]["login"],
                published=repo.get("created_at"),
                limit=500,
                item_url=repo.get("html_url"),
            )
        if result.items:
            result.has_record = True
            value = {
                "shown": len(result.items),
                "total_search_hits": data.get("total_count"),
                "warning": "Unreviewed. May be scanners, fakes or malware. Do not run.",
            }
            result.add_all("github_repositories", value, result.items)
        return result
