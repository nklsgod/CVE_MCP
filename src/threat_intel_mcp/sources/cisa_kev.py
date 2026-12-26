"""CISA Known Exploited Vulnerabilities catalog."""

from ..http import MB, Http
from ..sanitize import json_excerpt
from ..settings import Settings
from .base import Source, SourceResult

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class CisaKev(Source):
    name = "CISA KEV"
    timeout = 30.0

    async def fetch(self, cve_id: str, http: Http, settings: Settings) -> SourceResult:
        page = await http.get(URL, ttl=6 * 3600, max_bytes=20 * MB)
        catalog = page.json()
        entry = next((v for v in catalog["vulnerabilities"] if v.get("cveID") == cve_id), None)
        if entry is None:
            # The absence is a finding too, backed by the catalog version that was searched.
            result = SourceResult(has_record=False)
            header = {k: catalog.get(k) for k in ("title", "catalogVersion", "dateReleased", "count")}
            item = result.item(
                self.name, page, json_excerpt(header), trust="A", author="CISA", published=catalog.get("dateReleased")
            )
            result.add("kev", {"listed": False, "meaning": "Not listed does not mean not exploited."}, item)
            return result

        result = SourceResult()
        item = result.item(
            self.name, page, json_excerpt(entry), trust="A", author="CISA", published=entry.get("dateAdded")
        )
        result.add(
            "kev",
            {
                "listed": True,
                "date_added": entry.get("dateAdded"),
                "due_date_us_federal_agencies": entry.get("dueDate"),
                "known_ransomware_use": entry.get("knownRansomwareCampaignUse"),
            },
            item,
        )
        return result
