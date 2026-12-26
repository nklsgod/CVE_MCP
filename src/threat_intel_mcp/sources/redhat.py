"""Red Hat Security Data API. https://docs.redhat.com/en/documentation/red_hat_security_data_api"""

from ..sanitize import json_excerpt
from .base import Context, Source, SourceResult

URL = "https://access.redhat.com/hydra/rest/securitydata/cve/"
MAX_PACKAGES = 10


class RedHat(Source):
    name = "Red Hat"
    key = "redhat"

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(f"{URL}{cve_id}.json", allow=(404,))
        if page.status == 404:
            return SourceResult(has_record=False)
        data = page.json()
        result = SourceResult()
        meta = {"trust": "A", "author": "Red Hat", "published": data.get("public_date")}

        status = {k: data[k] for k in ("threat_severity", "cvss3", "cwe") if data.get(k)}
        main = result.item(self.name, page, json_excerpt(status), **meta)
        result.add("vendor_status", {"vendor": "Red Hat", "severity": data.get("threat_severity")}, main)
        cvss = data.get("cvss3") or {}
        if cvss.get("cvss3_base_score") and cvss.get("cvss3_scoring_vector"):
            vector = cvss["cvss3_scoring_vector"]
            score = {
                "version": vector.removeprefix("CVSS:").split("/")[0],
                "vectorString": vector,
                "baseScore": float(cvss["cvss3_base_score"]),
                "source": "Red Hat",
            }
            result.add("cvss", score, main)

        statement = data.get("statement")
        if statement:
            result.add("vendor_statement", "see evidence", result.item(self.name, page, statement, **meta))
        mitigation = data.get("mitigation")
        text = mitigation.get("value") if isinstance(mitigation, dict) else mitigation
        if text:
            item = result.item(self.name, page, text, limit=3000, **meta)
            result.add("vendor_mitigation", "see evidence", item)

        for source_field, name, keys in (
            ("affected_release", "fixed_packages", ("product_name", "advisory", "package")),
            ("package_state", "package_state", ("product_name", "package_name", "fix_state")),
        ):
            entries = [{k: e[k] for k in keys if k in e} for e in data.get(source_field) or []]
            if entries:
                # Unfixed products matter more than unaffected ones when the list is cut.
                entries.sort(key=lambda e: e.get("fix_state") == "Not affected")
                shown = entries[:MAX_PACKAGES]
                item = result.item(self.name, page, json_excerpt(shown), limit=3000, **meta)
                result.add(name, {"vendor": "Red Hat", "shown": len(shown), "total": len(entries)}, item)
        return result
