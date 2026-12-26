import copy
from collections.abc import Callable
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client

from threat_intel_mcp.http import Http
from threat_intel_mcp.server import build_server
from threat_intel_mcp.settings import Settings

CVE = "CVE-2021-44228"
NVD = "services.nvd.nist.gov"
CVE_ORG = "cveawg.mitre.org"
EPSS = "api.first.org"
KEV = "www.cisa.gov"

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
        }

    def absent(self) -> None:
        self.routes[NVD] = {"vulnerabilities": []}
        self.routes[CVE_ORG] = httpx2.Response(404, json={"error": "CVE_RECORD_DNE"})
        self.routes[EPSS] = {"data": []}
        self.routes[KEV]["vulnerabilities"] = []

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
        async with Client(build_server(web.http(), settings or Settings())) as client:
            return await client.call_tool(tool, args)

    return run
