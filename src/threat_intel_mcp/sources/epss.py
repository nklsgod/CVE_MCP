"""EPSS from FIRST.org. https://www.first.org/epss/api"""

from ..sanitize import json_excerpt
from .base import Context, Source, SourceResult

URL = "https://api.first.org/data/v1/epss"


class Epss(Source):
    name = "EPSS"
    key = "epss"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(URL, params={"cve": cve_id})
        rows = page.json()["data"]
        if not rows:
            return SourceResult(has_record=False)
        row = rows[0]
        result = SourceResult()
        # A statistical model by a forum of security teams: neither vendor nor authority.
        item = result.item(
            self.name, page, json_excerpt(row), trust="B", author="FIRST.org", published=row.get("date")
        )
        result.add(
            "epss",
            {
                "probability_30_days": float(row["epss"]),
                "percentile": float(row["percentile"]),
                "date": row.get("date"),
            },
            item,
        )
        return result
