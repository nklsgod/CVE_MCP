"""Index of Nuclei detection templates. Only the index is read, never a template."""

import json
import re

from ..http import MB
from ..sanitize import json_excerpt
from .base import Context, Source, SourceResult

URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
REPOSITORY = "https://github.com/projectdiscovery/nuclei-templates/blob/main/"


class Nuclei(Source):
    name = "Nuclei"
    key = "nuclei"
    timeout = 30.0

    async def fetch(self, cve_id: str, ctx: Context) -> SourceResult:
        page = await ctx.http.get(URL, ttl=24 * 3600, max_bytes=20 * MB)
        lines = page.body.split(b"\n")
        if not lines[0].lstrip().startswith(b'{"ID"'):
            raise KeyError("ID")
        needle = cve_id.encode()
        entries = [json.loads(line) for line in lines if needle in line]
        entry = next((e for e in entries if e.get("ID") == cve_id), None)
        if entry is None:
            return SourceResult(has_record=False)
        result = SourceResult()
        info = entry.get("Info", {})
        path = entry.get("file_path", "")
        safe_path = path if re.fullmatch(r"(?:[\w-]+/)+[\w.-]+\.yaml", path) else None
        item = result.item(
            self.name,
            page,
            json_excerpt({"ID": entry["ID"], "Name": info.get("Name"), "Severity": info.get("Severity"), "file_path": path}),
            trust="B",
            author="ProjectDiscovery",
            item_url=REPOSITORY + safe_path if safe_path else None,
            item_url_derived=True,
        )
        result.add("nuclei_template", {"available": True, "severity": info.get("Severity")}, item)
        return result
