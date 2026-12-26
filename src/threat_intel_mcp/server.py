"""MCP server definition: six read-only tools and one prompt."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, ToolAnnotations
from pydantic import Field

from . import __version__
from .cve import InvalidCveId, parse_cve_id
from .http import Http, RateLimit, SourceError
from .prompts import INSTRUCTIONS, analysis_prompt, check_language
from .report import Report, build_report, collect
from .settings import Settings
from .sources.base import Context, Source
from .sources.bluesky import Bluesky
from .sources.cisa_kev import CisaKev
from .sources.cve_org import CveOrg
from .sources.epss import Epss
from .sources.exploit_db import ExploitDb
from .sources.github import GitHub
from .sources.hacker_news import HackerNews
from .sources.mastodon import Mastodon
from .sources.msrc import Msrc
from .sources.nuclei import Nuclei
from .sources.nvd import Nvd
from .sources.reddit import Reddit
from .sources.redhat import RedHat
from .sources.rss import RssFeed
from .sources.ubuntu import Ubuntu
from .sources.x import X

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)

RECORDS: tuple[Source, ...] = (Nvd(), CveOrg())
FACTS: tuple[Source, ...] = (*RECORDS, Epss(), CisaKev())
VENDORS: tuple[Source, ...] = (Msrc(), RedHat(), Ubuntu())
EXPLOITS: tuple[Source, ...] = (ExploitDb(), Nuclei(), GitHub())

FACT_FIELDS = ("description", "cvss", "cwe", "epss", "kev", "ssvc")
ADVISORY_FIELDS = ("vendor_mitigation", "vendor_workaround")
EXPLOIT_FIELDS = ("exploit_db_entries", "nuclei_template", "github_repositories")
ADVISORY_ONLY = (
    *ADVISORY_FIELDS, "vendor_status", "vendor_description", "vendor_statement", "vendor_faq", "fixed_packages",
    "package_state", "cna_workarounds", "cna_solutions",
)  # fmt: skip

CveId = Annotated[str, Field(description="CVE ID, e.g. CVE-2021-44228", max_length=40)]
Days = Annotated[int, Field(description="How many days to look back", ge=1, le=365)]


def _validated(cve_id: str) -> str:
    try:
        return parse_cve_id(cve_id)
    except InvalidCveId as exc:
        raise ToolError(str(exc)) from None


def build_server(http: Http | None = None, settings: Settings | None = None) -> MCPServer:
    settings = settings or Settings.from_env()
    client = http or Http(
        rates={
            "services.nvd.nist.gov": (50 if settings.nvd_api_key else 5, 30.0),
            "api.github.com": (30 if settings.github_token else 10, 60.0),
            "api.x.com": (5, 60.0),
        }
    )
    community: tuple[Source, ...] = (
        HackerNews(), Bluesky(), Mastodon(), X(), Reddit(), *(RssFeed(f) for f in settings.config.rss_feeds),
    )  # fmt: skip
    # Stops a client that calls tools in a loop.
    calls = RateLimit(30, 60.0)

    async def gather(cve_id: str, sources: tuple[Source, ...], days: int = 30):
        cve = _validated(cve_id)
        try:
            await calls.acquire()
        except SourceError as exc:
            raise ToolError(f"Too many calls: {exc}") from None
        return cve, await collect(sources, cve, Context(client, settings, days))

    @asynccontextmanager
    async def lifespan(_: MCPServer) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await client.aclose()

    server = MCPServer(
        "threat-intel-mcp",
        title="Threat Intel",
        version=__version__,
        instructions=INSTRUCTIONS,
        log_level="WARNING",
        lifespan=lifespan,
    )

    @server.tool(title="CVE facts", annotations=READ_ONLY)
    async def get_cve_facts(cve_id: CveId) -> Report:
        """Get cited base facts for a CVE: description, affected versions, CVSS, CWE, EPSS, CISA KEV and SSVC.

        Queries NVD, CVE.org, FIRST.org and CISA. Failed sources are reported and do not stop the others.
        """
        cve, collected = await gather(cve_id, FACTS)
        return build_report(cve, collected, expected=FACT_FIELDS)

    @server.tool(title="Vendor advisories", annotations=READ_ONLY)
    async def get_advisories(cve_id: CveId) -> Report:
        """Get vendor advisory texts for a CVE, above all mitigations, workarounds and fixed packages.

        Queries Microsoft (MSRC), Red Hat and Ubuntu, and lists advisory links from NVD and CVE.org.
        """
        cve, collected = await gather(cve_id, (*VENDORS, *RECORDS))
        return build_report(cve, collected, expected=ADVISORY_FIELDS, only=ADVISORY_ONLY)

    @server.tool(title="Public exploits", annotations=READ_ONLY)
    async def find_exploits(cve_id: CveId) -> Report:
        """Find out whether public exploits or scanner templates for a CVE are indexed.

        Searches Exploit-DB, Nuclei and GitHub. Returns metadata and links only, never exploit code.
        """
        cve, collected = await gather(cve_id, EXPLOITS)
        return build_report(cve, collected, expected=EXPLOIT_FIELDS)

    @server.tool(title="Community signals", annotations=READ_ONLY)
    async def search_community(cve_id: CveId, days: Days = 30) -> Report:
        """Search recent community posts and security blogs that mention a CVE.

        Hacker News, Bluesky, Mastodon, X, Reddit and RSS feeds, as far as enabled and configured. Mostly
        unconfirmed content (trust level C). Feeds only contain a blog's latest posts, X only the last 7 days.
        """
        cve, collected = await gather(cve_id, community, days)
        return build_report(cve, collected, expected=())

    @server.tool(title="Match own environment", annotations=READ_ONLY)
    async def match_environment(cve_id: CveId) -> Report:
        """Compare a CVE with the user's own environment file. Call it only if the user asks about their environment.

        The comparison runs locally, and only the CVE ID is sent to NVD and CVE.org. Returns relevant entries only.
        "no_match" never means "not affected".
        """
        cve, collected = await gather(cve_id, RECORDS)
        return build_report(
            cve,
            collected,
            expected=(),
            only=(),
            with_links=False,
            match=True,
            environment_file=settings.environment_file,
        )

    @server.tool(title="Full CVE research", annotations=READ_ONLY)
    async def research_cve(
        cve_id: CveId,
        include_environment: Annotated[
            bool, Field(description="Also compare with the user's environment file. Only if the user asks for it.")
        ] = False,
    ) -> Report:
        """Collect everything for a full CVE analysis in one call: facts, advisories, exploits and community signals.

        Best choice for "analyse this CVE", because all evidence shares one ID range. Can take up to 40 seconds.
        """
        cve, collected = await gather(cve_id, (*FACTS, *VENDORS, *EXPLOITS, *community))
        return build_report(
            cve,
            collected,
            expected=(*FACT_FIELDS, *ADVISORY_FIELDS, *EXPLOIT_FIELDS),
            match=include_environment,
            environment_file=settings.environment_file,
        )

    @server.prompt(title="Analyse a CVE")
    def analyze_cve(
        cve_id: Annotated[str, Field(description="CVE ID, e.g. CVE-2021-44228")],
        include_environment: Annotated[str, Field(description="true or false (default): use environment.yaml")] = "",
        language: Annotated[str, Field(description="Answer language, e.g. German. Default: the user's")] = "",
    ) -> str:
        """Cited CVE analysis in a fixed format with eight sections."""
        flag = include_environment.strip().lower()
        try:
            if flag not in ("", "true", "false", "yes", "no", "ja", "nein"):
                raise ValueError("include_environment must be true or false")
            return analysis_prompt(parse_cve_id(cve_id), flag in ("true", "yes", "ja"), check_language(language))
        except ValueError as exc:
            raise MCPError(code=INVALID_PARAMS, message=str(exc)) from None

    return server
