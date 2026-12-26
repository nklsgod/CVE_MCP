"""Microsoft Security Response Center, the API behind the Security Update Guide."""

from ..sanitize import clean_text, html_to_text, json_excerpt
from .base import Context, Source, SourceResult

URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/"
FIELDS = {"Mitigation": "vendor_mitigation", "Workaround": "vendor_workaround"}


class Msrc(Source):
    name = "MSRC"
    key = "msrc"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(URL + cve_id, allow=(404,))
        if page.status == 404:
            return SourceResult(has_record=False)
        data = page.json()
        if data["cveNumber"] != cve_id:
            return SourceResult(has_record=False)
        result = SourceResult()
        meta = {"trust": "A", "author": "Microsoft", "published": data.get("releaseDate")}

        keys = (
            "cveTitle", "severity", "impact", "publiclyDisclosed", "exploited", "latestSoftwareRelease",
            "customerActionRequired", "latestRevisionDate", "baseScore", "vectorString",
        )  # fmt: skip
        status = {k: data[k] for k in keys if data.get(k) not in (None, "")}
        main = result.item(self.name, page, json_excerpt(status), **meta)
        result.add("vendor_status", {"vendor": "Microsoft", **status}, main)
        if data.get("vectorString") and data.get("baseScore"):
            vector = data["vectorString"]
            score = {
                "version": vector.removeprefix("CVSS:").split("/")[0],
                "vectorString": vector,
                "baseScore": float(data["baseScore"]),
                "source": "Microsoft",
            }
            result.add("cvss", score, main)

        description = clean_text(html_to_text(data.get("description") or ""))[0]
        if description:
            result.add("vendor_description", "see evidence", result.item(self.name, page, description, **meta))
        questions = []
        for article in data.get("articles") or []:
            text = clean_text(html_to_text(article.get("description") or ""))[0]
            if not text:
                continue
            if article.get("articleType") in FIELDS:
                item = result.item(self.name, page, text, limit=3000, **meta)
                result.add(FIELDS[article["articleType"]], "see evidence", item)
            elif article.get("articleType") == "FAQ":
                questions.append(text)
        if questions:
            item = result.item(self.name, page, "\n\n".join(questions), limit=3000, **meta)
            result.add("vendor_faq", "see evidence", item)
        return result
