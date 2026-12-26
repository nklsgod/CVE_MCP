"""Canonical's Ubuntu CVE data, read through OSV.dev.

ubuntu.com/security/cves/<id>.json has the same data but took 26 s or failed with HTTP 504 when
this module was written. https://google.github.io/osv.dev/api/
"""

from ..sanitize import json_excerpt
from .base import Context, Source, SourceResult

URL = "https://api.osv.dev/v1/vulns/UBUNTU-"
MAX_PACKAGES = 10


class Ubuntu(Source):
    name = "Ubuntu (via OSV.dev)"
    key = "ubuntu"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(URL + cve_id, allow=(404,))
        if page.status == 404:
            return SourceResult(has_record=False)
        data = page.json()
        result = SourceResult()
        packages = []
        for affected in data.get("affected") or []:
            fixed = [
                event["fixed"]
                for item in affected.get("ranges", [])
                for event in item.get("events", [])
                if "fixed" in event
            ]
            package = affected["package"]
            packages.append(
                {"ecosystem": package.get("ecosystem"), "name": package.get("name"), "fixed": fixed or None}
            )
        quoted = {k: data[k] for k in ("id", "modified", "withdrawn", "severity", "related") if data.get(k)}
        quoted["affected"] = packages[:MAX_PACKAGES]
        item = result.item(
            self.name, page, json_excerpt(quoted), trust="A", author="Canonical", published=data.get("published"),
            limit=3000,
        )  # fmt: skip
        value = {"vendor": "Ubuntu", "shown": len(packages[:MAX_PACKAGES]), "total": len(packages)}
        if data.get("withdrawn"):
            value["withdrawn"] = data["withdrawn"]
        result.add("fixed_packages", value, item)
        for ref in data.get("references") or []:
            if ref.get("type") == "ADVISORY":
                result.link(ref.get("url"), ["Vendor Advisory"], item)
        return result
