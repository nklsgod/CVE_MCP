"""NVD API 2.0. https://nvd.nist.gov/developers/vulnerabilities"""

import re
from typing import Any

from ..http import SourceError
from ..sanitize import json_excerpt
from ..versions import AffectedProduct, from_cpe_match, split_cpe
from .base import Context, Source, SourceResult

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_CPES = 15
# NVD identifies some scorers only by UUID. This one is CISA's Vulnrichment program.
SCORERS = {"134c704f-9b21-4f2e-91b3-4a467353bcc0": "CISA-ADP"}


def _english(entries: list[dict[str, Any]]) -> str | None:
    return next((e["value"] for e in entries if e.get("lang", "").startswith("en")), None)


class Nvd(Source):
    name = "NVD"
    key = "nvd"
    timeout = 35.0

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        headers = {"apiKey": ctx.settings.nvd_api_key} if ctx.settings.nvd_api_key else None
        page = await ctx.http.get(URL, params={"cveId": cve_id}, headers=headers, allow=(404,))
        if page.status == 404:
            # NVD answers an unknown CVE with 200 and an empty list. 404 means a bad request or key.
            raise SourceError("HTTP 404: request rejected, check NVD_API_KEY if it is set")
        records = page.json()["vulnerabilities"]
        if not records:
            return SourceResult(record="absent", has_record=False)

        cve = records[0]["cve"]
        result = SourceResult(record="rejected" if cve.get("vulnStatus") == "Rejected" else "published")
        published = cve.get("published")
        description = _english(cve.get("descriptions", [])) or ""
        main = result.item(
            self.name, page, description, trust="A", author=cve.get("sourceIdentifier"), published=published
        )
        result.add("description", "see evidence", main)
        for ref in cve.get("references", []):
            result.link(ref.get("url"), ref.get("tags"), main)

        self._scores(cve, page, published, result)
        self._weaknesses(cve, page, published, result)
        self._affected(cve, page, published, description, result)
        return result

    def _scores(self, cve: dict[str, Any], page: Any, published: str | None, result: SourceResult) -> None:
        # The excerpt keeps the original values. Only the facts get readable scorer names.
        quoted, scores = [], []
        for key, metrics in cve.get("metrics", {}).items():
            if not key.startswith("cvssMetric"):
                continue
            for metric in metrics:
                data = metric["cvssData"]
                scorer = metric.get("source", "")
                score = {k: data[k] for k in ("version", "vectorString", "baseScore", "baseSeverity") if k in data}
                if "baseSeverity" in metric:  # CVSS 2.0 keeps the severity outside cvssData.
                    score["baseSeverity"] = metric["baseSeverity"]
                quoted.append({"source": scorer, **score})
                scores.append({**score, "source": SCORERS.get(scorer, scorer)})
        if scores:
            item = result.item(self.name, page, json_excerpt(quoted), trust="A", author="NVD", published=published)
            for score in scores:
                result.add("cvss", score, item)

    def _weaknesses(self, cve: dict[str, Any], page: Any, published: str | None, result: SourceResult) -> None:
        weaknesses = [
            {"source": w.get("source"), "value": d["value"]}
            for w in cve.get("weaknesses", [])
            for d in w.get("description", [])
            if d.get("value", "").startswith("CWE-")
        ]
        if weaknesses:
            item = result.item(self.name, page, json_excerpt(weaknesses), trust="A", author="NVD", published=published)
            by_source: dict[str, set[str]] = {}
            for w in weaknesses:
                by_source.setdefault(w["source"] or "unknown", set()).add(w["value"])
            for source, ids in by_source.items():
                result.add("cwe", {"ids": sorted(ids), "source": SCORERS.get(source, source)}, item)

    def _affected(
        self, cve: dict[str, Any], page: Any, published: str | None, description: str, result: SourceResult
    ) -> None:
        keys = ("criteria", "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
        matches: list[dict[str, Any]] = []
        products: list[AffectedProduct] = []
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable"):
                        matches.append({k: match[k] for k in keys if k in match})
                        products.append(from_cpe_match(matches[-1], conditional=config.get("operator") == "AND"))
        if not matches:
            return
        words = set(re.findall(r"[a-z0-9]+", description.lower()))

        def not_mentioned(match: dict[str, Any]) -> bool:
            # Popular libraries list hundreds of downstream products. Show the named ones first.
            product = split_cpe(match["criteria"])[4]
            return not words.intersection(p for p in re.split(r"[^a-z0-9]+", product.lower()) if len(p) > 2)

        shown = sorted(matches, key=not_mentioned)[:MAX_CPES]
        item = result.item(
            self.name, page, json_excerpt(shown), trust="A", author="NVD", published=published, limit=4000
        )
        result.affected += [(product, item) for product in products]
        result.add("affected_cpe", {"shown": shown, "total": len(matches)}, item)
