"""Runs sources in parallel and merges their results into one cited report."""

import asyncio
import logging
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from pydantic import BaseModel, Field

from .environment import EnvironmentReport, check_environment
from .http import SourceError
from .models import (
    NOTICE,
    Conflict,
    Evidence,
    Fact,
    QueriedSource,
    RecordStatus,
    Reference,
    SkippedSource,
    Sources,
)
from .sanitize import EXCERPT_LIMIT, clean_text, json_excerpt
from .sources.base import Context, Item, Source, SourceResult

log = logging.getLogger(__name__)

MAX_REFERENCES = 30
STATUS_NOTES: dict[RecordStatus, str] = {
    "found": "A CVE record exists.",
    "reserved": "The CVE ID is reserved, but no details are published yet.",
    "rejected": "The CVE ID was rejected and should not be used. See the evidence for the reason.",
    "not_found": "Neither NVD nor CVE.org has a record for this ID. Check it for typos. Do not infer any details.",
    "unknown": "Whether the record exists is unclear, because a record source failed or was not queried.",
    "not_checked": "This tool does not check whether the CVE record exists. Use get_cve_facts for that.",
}
# Which source is expected to deliver which field.
EXPECTED = {
    "description": ("NVD", "CVE.org"),
    "cvss": ("NVD", "CVE.org"),
    "cwe": ("NVD", "CVE.org"),
    "epss": ("EPSS",),
    "kev": ("CISA KEV",),
    "ssvc": ("CVE.org",),
    "vendor_mitigation": ("MSRC", "Red Hat"),
    "vendor_workaround": ("MSRC",),
    "exploit_db_entries": ("Exploit-DB",),
    "nuclei_template": ("Nuclei",),
    "github_repositories": ("GitHub",),
}


class Report(BaseModel):
    notice: str = NOTICE
    cve_id: str
    status: RecordStatus
    status_note: str
    facts: list[Fact]
    not_documented: list[SkippedSource] = Field(description="Fields without evidence. Report them as not documented.")
    conflicts: list[Conflict]
    references: list[Reference]
    references_total_all_sources: int
    evidence: list[Evidence]
    environment: EnvironmentReport
    sources: Sources


@dataclass
class Collected:
    results: list[tuple[str, SourceResult]] = field(default_factory=list)
    sources: Sources = field(default_factory=Sources)


async def _run(source: Source, cve_id: str, ctx: Context) -> SourceResult | str:
    """Return the result, or the reason for the failure. One source never breaks the others."""
    try:
        async with asyncio.timeout(source.timeout):
            return await source.fetch(cve_id, ctx)
    except TimeoutError:
        return f"timeout after {source.timeout:.0f} s"
    except SourceError as exc:
        return str(exc)
    except Exception as exc:  # A changed response format must not take the whole answer down.
        log.warning("source %s failed: %s", source.name, type(exc).__name__)
        return f"unexpected response format ({type(exc).__name__})"


async def collect(sources: Sequence[Source], cve_id: str, ctx: Context) -> Collected:
    collected = Collected()
    active = []
    for source in sources:
        if getattr(ctx.settings.config.sources, source.key):
            reason = source.skip_reason(ctx.settings)
        else:
            reason = "disabled in the configuration"
        if reason:
            collected.sources.not_queried.append(SkippedSource(source=source.name, reason=reason))
        else:
            active.append(source)
    outcomes = await asyncio.gather(*(_run(s, cve_id, ctx) for s in active))
    for source, outcome in zip(active, outcomes, strict=True):
        if isinstance(outcome, str):
            collected.sources.failed.append(SkippedSource(source=source.name, reason=outcome))
            continue
        collected.results.append((source.name, outcome))
        result = "data" if outcome.has_record else "no_record"
        collected.sources.queried.append(QueriedSource(source=source.name, result=result))
    return collected


def _status(collected: Collected) -> RecordStatus:
    queried = {s.source for s in (*collected.sources.queried, *collected.sources.failed)}
    if not queried & {"NVD", "CVE.org"}:
        return "not_checked"
    states = [r.record for _, r in collected.results if r.record]
    for state, status in (("rejected", "rejected"), ("published", "found"), ("reserved", "reserved")):
        if state in states:
            return status
    return "not_found" if states.count("absent") == 2 else "unknown"


def _merge(facts: list[Fact], trust: dict[str, str]) -> list[Fact]:
    """Combine equal claims from several sources into one fact with several evidence IDs."""
    merged: list[Fact] = []
    for fact in facts:
        same = next((m for m in merged if m.field == fact.field and m.value == fact.value), None)
        if same:
            same.evidence += [e for e in fact.evidence if e not in same.evidence]
        else:
            merged.append(fact)
    for fact in merged:
        fact.unconfirmed = all(trust[e] == "C" for e in fact.evidence)
    return merged


def _conflicts(facts: list[Fact]) -> list[Conflict]:
    conflicts = []
    by_version: dict[str, list[Fact]] = {}
    for fact in facts:
        if fact.field == "cvss":
            by_version.setdefault(str(fact.value["version"]), []).append(fact)
    for version, claims in by_version.items():
        if len({c.value["baseScore"] for c in claims}) > 1:
            conflicts.append(Conflict(field=f"cvss {version}", claims=claims))
    cwes = [f for f in facts if f.field == "cwe"]
    if len({tuple(f.value["ids"]) for f in cwes}) > 1:
        conflicts.append(Conflict(field="cwe", claims=cwes))
    kev = [f for f in facts if f.field == "kev"]
    ssvc = [f for f in facts if f.field == "ssvc"]
    active = [f for f in ssvc if str(f.value.get("Exploitation", "")).lower() == "active"]
    listed = [f for f in kev if f.value["listed"]]
    if kev and ssvc and bool(active) != bool(listed):
        conflicts.append(Conflict(field="active exploitation", claims=kev + ssvc))
    return conflicts


def _with_match_evidence(
    collected: Collected, environment_file: Path | None
) -> tuple[Collected, EnvironmentReport, list[Item]]:
    """Compare the environment and add an excerpt with exactly the statement behind each match."""
    affected = [a for _, r in collected.results for a in r.affected]
    report, links = check_environment(environment_file, affected)
    added: dict[tuple[str, str], Item] = {}
    items = []
    for _, item, statement in links:
        text, truncated = clean_text(json_excerpt(statement), EXCERPT_LIMIT)
        quote = added.setdefault(
            (item.source, text), replace(item, excerpt=text, truncated=truncated, item_url=None)
        )
        items.append(quote)
    if added:
        extra = ("environment match", SourceResult(items=list(added.values())))
        collected = replace(collected, results=[*collected.results, extra])
    return collected, report, items


def build_report(
    cve_id: str,
    collected: Collected,
    *,
    expected: Collection[str],
    only: Collection[str] | None = None,
    with_links: bool = True,
    environment_file: Path | None = None,
    match: bool = False,
) -> Report:
    """Merge the results.

    `expected` lists the fields to report as undocumented when missing. `only` keeps just these
    fields and the evidence they need.
    """
    environment = EnvironmentReport(state="not_requested", note="The environment was not part of this request.")
    match_items: list[Item] = []
    if match:
        collected, environment, match_items = _with_match_evidence(collected, environment_file)

    results = []
    for name, result in collected.results:
        findings = [f for f in result.findings if only is None or f.field in only]
        links = result.links if with_links else []
        items = result.items
        if only is not None:
            needed = {*(i for f in findings for i in f.items), *(link.item for link in links), *match_items}
            items = [i for i in items if i in needed]
        results.append((name, replace(result, items=items, findings=findings, links=links)))
    collected = replace(collected, results=results)

    ids: dict[Item, str] = {}
    evidence = []
    for _, result in collected.results:
        for item in result.items:
            ids[item] = f"S{len(ids) + 1}"
            evidence.append(
                Evidence(
                    id=ids[item],
                    source=item.source,
                    author=item.author,
                    url=item.url,
                    published=item.published,
                    retrieved_at=item.retrieved_at,
                    trust=item.trust,
                    untrusted_excerpt=item.excerpt,
                    truncated=item.truncated,
                    item_url=item.item_url,
                    item_url_derived=item.item_url_derived and item.item_url is not None,
                )
            )
    for own, item in zip(environment.matches, match_items, strict=True):
        own.evidence.append(ids[item])
    facts = _merge(
        [
            Fact(field=f.field, value=f.value, evidence=[ids[i] for i in f.items])
            for _, result in collected.results
            for f in result.findings
        ],
        {e.id: e.trust for e in evidence},
    )

    references: dict[str, Reference] = {}
    for _, result in collected.results:
        for link in result.links:
            ref = references.setdefault(link.url, Reference(url=link.url, tags=[], named_by=[]))
            ref.tags += [t for t in link.tags if t not in ref.tags]
            if ids[link.item] not in ref.named_by:
                ref.named_by.append(ids[link.item])
    # Vendor advisories and mitigations are the most useful links when the list is cut.
    useful = {"vendor advisory", "vendor-advisory", "mitigation", "patch"}
    ordered = sorted(references.values(), key=lambda r: not useful.intersection(t.lower() for t in r.tags))

    failed = {f.source for f in collected.sources.failed}
    present = {f.field for f in facts}
    missing = []
    for name in expected:
        if name not in present:
            down = [s for s in EXPECTED[name] if s in failed]
            reason = f"source failed: {', '.join(down)}" if down else "no queried source has this information"
            missing.append(SkippedSource(source=name, reason=reason))

    status = _status(collected)
    return Report(
        cve_id=cve_id,
        status=status,
        status_note=STATUS_NOTES[status],
        facts=facts,
        not_documented=missing,
        conflicts=_conflicts(facts),
        references=ordered[:MAX_REFERENCES],
        references_total_all_sources=len(references),
        evidence=evidence,
        environment=environment,
        sources=collected.sources,
    )
