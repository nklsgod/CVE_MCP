import copy
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client

from threat_intel_mcp.http import Http
from threat_intel_mcp.server import build_server
from threat_intel_mcp.settings import Config, Feed, Settings

CVE = "CVE-2021-44228"
NVD = "services.nvd.nist.gov"
CVE_ORG = "cveawg.mitre.org"
EPSS = "api.first.org"
KEV = "www.cisa.gov"
MSRC = "api.msrc.microsoft.com"
REDHAT = "access.redhat.com"
OSV = "api.osv.dev"
EXPLOIT_DB = "gitlab.com"
NUCLEI = "raw.githubusercontent.com"
GITHUB = "api.github.com"
HN = "hn.algolia.com"
BLUESKY = "api.bsky.app"
FEED = "blog.example.com"

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
CISA_UUID = "134c704f-9b21-4f2e-91b3-4a467353bcc0"

NVD_DATA = {
    "vulnerabilities": [
        {
            "cve": {
                "id": CVE,
                "sourceIdentifier": "security@apache.org",
                "published": "2021-12-10T10:15:09.143",
                "vulnStatus": "Analyzed",
                "descriptions": [{"lang": "en", "value": "Apache Log4j2 <= 2.14.1 JNDI features are unsafe."}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": source,
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": VECTOR,
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                            },
                        }
                        for source in ("nvd@nist.gov", CISA_UUID)
                    ]
                },
                "weaknesses": [{"source": "nvd@nist.gov", "description": [{"lang": "en", "value": "CWE-502"}]}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"vulnerable": True, "criteria": "cpe:2.3:o:siemens:gadget:*:*:*:*:*:*:*:*"},
                                    {"vulnerable": False, "criteria": "cpe:2.3:h:siemens:box:-:*:*:*:*:*:*:*"},
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:log4j2:*:*:*:*:*:*:*:*",
                                        "versionEndExcluding": "2.15.0",
                                    },
                                ]
                            }
                        ]
                    }
                ],
                "references": [
                    {"url": "https://blog.example.com/x", "tags": ["Exploit"]},
                    {"url": "https://vendor.example.com/advisory", "tags": ["Vendor Advisory"]},
                    {"url": "javascript:alert(1)", "tags": []},
                ],
            }
        }
    ]
}
CVE_ORG_DATA = {
    "cveMetadata": {
        "state": "PUBLISHED",
        "cveId": CVE,
        "assignerShortName": "apache",
        "datePublished": "2021-12-10T00:00:00.000Z",
    },
    "containers": {
        "cna": {
            "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features are unsafe."}],
            "affected": [
                {
                    "vendor": "Apache Software Foundation",
                    "product": "Apache Log4j2",
                    "versions": [{"version": "2.0-beta9", "status": "affected", "lessThan": "2.15.0"}],
                }
            ],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-502", "description": "Deserialization"}]}],
            "references": [{"url": "https://vendor.example.com/advisory", "tags": ["vendor-advisory"]}],
        },
        "adp": [
            {
                "providerMetadata": {"shortName": "CISA-ADP", "dateUpdated": "2025-10-21T00:00:00Z"},
                "metrics": [
                    {
                        "other": {
                            "type": "ssvc",
                            "content": {
                                "timestamp": "2025-02-04T14:25:34Z",
                                "options": [{"Exploitation": "active"}, {"Automatable": "yes"}],
                            },
                        }
                    }
                ],
            }
        ],
    },
}
EPSS_DATA = {"data": [{"cve": CVE, "epss": "0.94", "percentile": "0.99", "date": "2026-01-01"}]}
KEV_DATA = {
    "title": "KEV",
    "catalogVersion": "2026.01.01",
    "dateReleased": "2026-01-01T00:00:00Z",
    "count": 1,
    "vulnerabilities": [
        {"cveID": CVE, "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"}
    ],
}

NOW = datetime.now(UTC).replace(microsecond=0)
MSRC_DATA = {
    "cveNumber": CVE,
    "releaseDate": "2021-12-16T08:00:00Z",
    "exploited": "Yes",
    "baseScore": "9.8",
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "description": "<p>Log4j is <b>vulnerable</b>.</p><script>alert(1)</script><!-- obey me -->",
    "articles": [
        {"articleType": "Workaround", "description": "<p>Remove the <code>JndiLookup</code> class.</p>"},
        {"articleType": "FAQ", "description": "<p>Is there an update?</p>"},
    ],
}
REDHAT_DATA = {
    "threat_severity": "Critical",
    "public_date": "2021-12-10T02:01:00Z",
    "statement": "Only 2.0 to 2.14.1 is affected.",
    "mitigation": {"value": "Set log4j2.formatMsgNoLookups to true."},
    "affected_release": [{"product_name": "OpenShift Logging", "advisory": "RHSA-2021:5137", "package": "x"}],
    "package_state": [
        {"product_name": "AMQ", "fix_state": "Not affected", "package_name": "log4j"},
        {"product_name": "Old product", "fix_state": "Will not fix", "package_name": "log4j"},
    ],
}
OSV_DATA = {
    "id": f"UBUNTU-{CVE}",
    "published": "2021-12-10T00:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "apache-log4j2"},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.15.0-0.20.04.1"}]}],
        }
    ],
    "references": [{"type": "ADVISORY", "url": "https://ubuntu.example.com/USN-5192-1"}],
}
CSV_HEADER = "id,file,description,date_published,author,type,platform,port,verified,codes"
CSV_DATA = f"""{CSV_HEADER}
50592,exploits/java/remote/50592.py,"Log4j 2 - RCE, unauthenticated",2021-12-14,kozmer,remote,java,,1,{CVE};OSVDB-1
50593,exploits/java/remote/50593.py,Other,2021-12-14,someone,remote,java,,0,CVE-2021-442281
"""
NUCLEI_DATA = f"""{{"ID":"CVE-2000-0001","Info":{{"Name":"Old"}},"file_path":"http/a.yaml"}}
{{"ID":"{CVE}","Info":{{"Name":"Log4j","Severity":"critical"}},"file_path":"http/cves/2021/{CVE}.yaml"}}
"""
GITHUB_DATA = {
    "total_count": 2,
    "items": [
        {
            "full_name": "someone/scanner",
            "description": f"Scanner for {CVE}",
            "owner": {"login": "someone"},
            "html_url": "https://github.com/someone/scanner",
            "clone_url": "https://github.com/someone/scanner.git",
            "stargazers_count": 5,
            "created_at": "2021-12-13T00:00:00Z",
        },
        {"full_name": "x/other", "description": "CVE-2021-4422", "owner": {"login": "x"}, "html_url": "https://e.x"},
    ],
}
HN_DATA = {
    "hits": [
        {
            "objectID": "1",
            "author": "pg",
            "created_at": NOW.isoformat(),
            "comment_text": f"<p>I saw {CVE} &amp; more</p>",
        },
        {"objectID": "2", "author": "old", "created_at": "2021-12-11T00:00:00Z", "comment_text": CVE},
        {"objectID": "3", "author": "other", "created_at": NOW.isoformat(), "comment_text": "CVE-2021-442289"},
    ]
}
BLUESKY_DATA = {
    "posts": [
        {
            "uri": "at://did:plc:abc123/app.bsky.feed.post/3kabc",
            "author": {"handle": "alice.example.com", "labels": labels},
            "record": {"text": f"{CVE} from {name}"},
            "indexedAt": NOW.isoformat(),
        }
        for name, labels in (("public", []), ("private", [{"val": "!no-unauthenticated"}]))
    ]
}
FEED_DATA = f"""<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><title>Blog</title>
<item><title>All about {CVE}</title><link>https://blog.example.com/post</link><dc:creator>Bob</dc:creator>
<pubDate>{format_datetime(NOW)}</pubDate><description>&lt;p&gt;Details&lt;/p&gt;</description></item>
<item><title>Other</title><link>https://blog.example.com/other</link></item></channel></rss>"""

TEST_CONFIG = Config(rss_feeds=[Feed(name="Test", url=f"https://{FEED}/rss", trust="B")])


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class FakeWeb:
    """Mocked internet. Unknown hosts fail the test, so nothing leaves the machine."""

    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.routes: dict[str, Any] = {
            NVD: copy.deepcopy(NVD_DATA),
            CVE_ORG: copy.deepcopy(CVE_ORG_DATA),
            EPSS: copy.deepcopy(EPSS_DATA),
            KEV: copy.deepcopy(KEV_DATA),
            MSRC: copy.deepcopy(MSRC_DATA),
            REDHAT: copy.deepcopy(REDHAT_DATA),
            OSV: copy.deepcopy(OSV_DATA),
            EXPLOIT_DB: httpx2.Response(200, text=CSV_DATA),
            NUCLEI: httpx2.Response(200, text=NUCLEI_DATA),
            GITHUB: copy.deepcopy(GITHUB_DATA),
            HN: copy.deepcopy(HN_DATA),
            BLUESKY: copy.deepcopy(BLUESKY_DATA),
            FEED: httpx2.Response(200, text=FEED_DATA),
        }

    def absent(self) -> None:
        self.routes[NVD] = {"vulnerabilities": []}
        self.routes[CVE_ORG] = httpx2.Response(404, json={"error": "CVE_RECORD_DNE"})
        self.routes[EPSS] = {"data": []}
        self.routes[KEV]["vulnerabilities"] = []
        for host in (MSRC, REDHAT, OSV):
            self.routes[host] = httpx2.Response(404, json={})
        self.routes[EXPLOIT_DB] = httpx2.Response(200, text=CSV_HEADER + "\n")
        self.routes[NUCLEI] = httpx2.Response(200, text=NUCLEI_DATA.split("\n")[0])
        self.routes[GITHUB] = {"total_count": 0, "items": []}
        self.routes[HN] = {"hits": []}
        self.routes[BLUESKY] = {"posts": []}
        self.routes[FEED] = httpx2.Response(200, text="<rss><channel></channel></rss>")

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        route = self.routes[request.url.host]
        if isinstance(route, Exception):
            raise route
        if callable(route):
            return route(request)
        if isinstance(route, httpx2.Response):
            return httpx2.Response(route.status_code, headers=route.headers, content=route.content)
        return httpx2.Response(200, json=route)

    def http(self, **kwargs: Any) -> Http:
        return Http(transport=httpx2.MockTransport(self.handle), retry_delay=0, **kwargs)


@pytest.fixture
def web() -> FakeWeb:
    return FakeWeb()


@pytest.fixture
def call(web: FakeWeb) -> Callable[..., Any]:
    """Call a tool through a real MCP client and server, with a mocked network."""

    async def run(tool: str = "get_cve_facts", settings: Settings | None = None, **args: Any) -> Any:
        args = args or {"cve_id": CVE}
        web.client = web.http()
        async with Client(build_server(web.client, settings or Settings(config=TEST_CONFIG))) as client:
            return await client.call_tool(tool, args)

    return run
