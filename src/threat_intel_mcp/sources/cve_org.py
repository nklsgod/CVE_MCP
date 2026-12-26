"""CVE.org record from the CVE Services API, including CISA's enrichment container."""

from typing import Any

from ..http import Fetched, SourceError
from ..sanitize import json_excerpt
from ..versions import from_cve_record
from .base import Context, Source, SourceResult

URL = "https://cveawg.mitre.org/api/cve/"
MAX_PRODUCTS = 10
MAX_VERSIONS = 15
STATES = {"PUBLISHED": "published", "RESERVED": "reserved", "REJECTED": "rejected"}


def _text(entries: list[dict[str, Any]]) -> str:
    """English if available, otherwise the first language given."""
    values = [e["value"] for e in entries if e.get("lang", "").lower().startswith("en")]
    return (values or [e["value"] for e in entries] or [""])[0]


class CveOrg(Source):
    name = "CVE.org"
    key = "cve_org"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(URL + cve_id, allow=(404,))
        data = page.json()
        if page.status == 404:
            if data.get("error") != "CVE_RECORD_DNE":
                raise SourceError("HTTP 404")
            return SourceResult(record="absent", has_record=False)

        meta = data["cveMetadata"]
        result = SourceResult(record=STATES.get(meta["state"]))
        cna = data.get("containers", {}).get("cna", {})
        author = meta.get("assignerShortName")
        published = meta.get("datePublished")
        text = _text(cna.get("descriptions") or cna.get("rejectedReasons") or [])
        main = result.item(
            self.name, page, text or json_excerpt(meta), trust="A", author=author, published=published
        )
        if text:
            result.add("description", "see evidence", main)
        for ref in cna.get("references", []):
            result.link(ref.get("url"), ref.get("tags"), main)

        self._affected(cna, page, author, published, result)
        for text_field in ("workarounds", "solutions", "exploits"):
            value = _text(cna.get(text_field) or [])
            if value:
                item = result.item(self.name, page, value, trust="A", author=author, published=published)
                result.add(f"cna_{text_field}", "see evidence", item)
        self._scoring(cna, page, author, published, result)
        for adp in data.get("containers", {}).get("adp", []):
            self._enrichment(adp, page, result)
        return result

    def _affected(
        self, cna: dict[str, Any], page: Fetched, author: str | None, published: str | None, result: SourceResult
    ) -> None:
        affected = cna.get("affected") or []
        if not affected:
            return
        shown = []
        for entry in affected[:MAX_PRODUCTS]:
            part = {k: entry[k] for k in ("vendor", "product", "packageName", "defaultStatus") if k in entry}
            versions = entry.get("versions", [])
            part["versions"] = versions[:MAX_VERSIONS]
            if len(versions) > MAX_VERSIONS:
                part["versions_total"] = len(versions)
            shown.append(part)
        item = result.item(
            self.name, page, json_excerpt(shown), trust="A", author=author, published=published, limit=4000
        )
        result.affected += [(from_cve_record(entry), item) for entry in affected]
        result.add("affected", {"shown": shown, "total": len(affected)}, item)

    def _scoring(
        self, container: dict[str, Any], page: Fetched, author: str | None, published: str | None, result: SourceResult
    ) -> None:
        scores = [
            {k: value[k] for k in ("version", "vectorString", "baseScore", "baseSeverity") if k in value}
            for metric in container.get("metrics", [])
            for key, value in metric.items()
            if key.startswith("cvssV")
        ]
        if scores:
            item = result.item(self.name, page, json_excerpt(scores), trust="A", author=author, published=published)
            for score in scores:
                result.add("cvss", {**score, "source": author}, item)
        cwes = [
            {k: d[k] for k in ("cweId", "description") if k in d}
            for problem in container.get("problemTypes", [])
            for d in problem.get("descriptions", [])
            if d.get("cweId")
        ]
        if cwes:
            item = result.item(self.name, page, json_excerpt(cwes), trust="A", author=author, published=published)
            result.add("cwe", {"ids": sorted({c["cweId"] for c in cwes}), "source": author}, item)

    def _enrichment(self, adp: dict[str, Any], page: Fetched, result: SourceResult) -> None:
        provider = adp.get("providerMetadata", {})
        author = provider.get("shortName")
        updated = provider.get("dateUpdated")
        self._scoring(adp, page, author, updated, result)
        if author != "CISA-ADP":
            return
        for metric in adp.get("metrics", []):
            other = metric.get("other", {})
            if other.get("type") != "ssvc":
                continue
            content = other["content"]
            options = {k: v for option in content.get("options", []) for k, v in option.items()}
            item = result.item(
                self.name, page, json_excerpt(content), trust="A", author=author, published=content.get("timestamp")
            )
            result.add("ssvc", options, item)
