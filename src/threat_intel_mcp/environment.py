"""The user's own environment and its match with a CVE.

Only local.py may import this module. The MCP server must not, because its answers leave the
computer. Tests check that.
"""

import re
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from .sources.base import Item
from .versions import AffectedProduct, parse_version

MAX_ITEMS = 2000

Verdict = Literal["affected_per_own_data", "possibly_affected", "no_match"]


def _version(value: Any) -> Any:
    if isinstance(value, float):
        # YAML turns 2.10 into 2.1, which would silently compare the wrong version.
        raise ValueError("put the version in quotes, e.g. '2.10'")
    return str(value) if type(value) is int else value


def _lower(value: Any) -> Any:
    german = {
        "intern": "internal", "isoliert": "isolated",
        "niedrig": "low", "mittel": "medium", "hoch": "high", "kritisch": "critical",
    }  # fmt: skip
    return german.get(value.lower(), value.lower()) if isinstance(value, str) else value


Text = Annotated[str, Field(max_length=200)]
Note = Annotated[str, Field(max_length=2000)]
Days = Annotated[int, Field(ge=0, le=3650)]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Product(_Section):
    product: Annotated[str, Field(min_length=1, max_length=200)]
    vendor: Text | None = None
    version: Annotated[Text | None, BeforeValidator(_version)] = None
    count: Annotated[int, Field(ge=0)] | None = None
    exposure: Annotated[Literal["internet", "internal", "isolated"] | None, BeforeValidator(_lower)] = None
    criticality: Annotated[Literal["low", "medium", "high", "critical"] | None, BeforeValidator(_lower)] = None
    note: Note | None = None


class Control(_Section):
    name: Annotated[str, Field(min_length=1, max_length=200)]
    applies_to: list[Text] = []
    note: Note | None = None


class Detection(_Section):
    tool: Text | None = None
    query_language: Text | None = None


class Policies(_Section):
    class Deadlines(_Section):
        actively_exploited: Days | None = None
        critical: Days | None = None
        high: Days | None = None
        medium: Days | None = None
        low: Days | None = None

    patch_deadline_days: Deadlines | None = None


class Environment(_Section):
    products: Annotated[list[Product], Field(max_length=MAX_ITEMS)] | None = None
    controls: Annotated[list[Control], Field(max_length=MAX_ITEMS)] | None = None
    detection: list[Detection] | None = None
    policies: Policies | None = None
    notes: Note | None = None


class OwnEvidence(BaseModel):
    id: str
    section: str
    label: Literal["own statement"] = "own statement"
    content: dict[str, Any]


Reason = Literal[
    "no_version", "outside_ranges", "unclear_own_version", "unclear_source", "similar_name", "conditional", "in_range"
]


class Match(BaseModel):
    product: Product
    verdict: Verdict
    reason: Reason
    evidence: list[str]  # E = own statement, S = external source


@dataclass
class MatchResult:
    verdict: Verdict
    matches: list[Match]
    own_evidence: list[OwnEvidence]


# --- Matching


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z]+|\d+", text.lower())


_VENDOR_NOISE = {
    "inc", "corp", "corporation", "foundation", "software", "project", "the", "ltd", "llc", "gmbh", "ag", "co",
}  # fmt: skip


def _name_match(own: Product, other: AffectedProduct) -> Literal["exact", "similar"] | None:
    own_vendor = set(_words(own.vendor or "")) - _VENDOR_NOISE
    other_vendor = set(_words(other.vendor)) - _VENDOR_NOISE
    vendors = own_vendor | other_vendor
    mine = [w for w in _words(own.product) if w not in vendors] or _words(own.product)
    vendor_fits = not own_vendor or not other_vendor or bool(own_vendor & other_vendor)
    best: Literal["exact", "similar"] | None = None
    for name in other.names:
        theirs = [w for w in _words(name) if w not in vendors] or _words(name)
        if not mine or not theirs:
            continue
        if "".join(mine) == "".join(theirs):
            if vendor_fits:
                return "exact"
            best = "similar"
        elif vendor_fits:
            shorter, longer = sorted((mine, theirs), key=len)
            # "log4j" and "log4j-core", or "Windows Server 2019 (Core)": same start, extra words.
            if longer[: len(shorter)] == shorter and any(len(w) > 2 for w in shorter):
                best = "similar"
    return best


RANK: dict[Verdict, int] = {"affected_per_own_data": 2, "possibly_affected": 1, "no_match": 0}


def _judge(own: Product, other: AffectedProduct, closeness: str) -> tuple[Verdict, Reason, Any]:
    if own.version is None:
        return "possibly_affected", "no_version", other.raw
    status, raw = other.status(own.version)
    if status is False:
        return "no_match", "outside_ranges", raw
    if status is None:
        why: Reason = "unclear_own_version" if parse_version(own.version) is None else "unclear_source"
        return "possibly_affected", why, raw
    if closeness == "similar":
        return "possibly_affected", "similar_name", raw
    if other.conditional:
        return "possibly_affected", "conditional", raw
    return "affected_per_own_data", "in_range", raw


def match_environment(
    environment: Environment, affected: list[tuple[AffectedProduct, Item]]
) -> tuple[MatchResult, list[tuple[Match, Item, Any]]]:
    """Return the result and, per match, the external item and statement it rests on."""
    own_evidence: list[OwnEvidence] = []

    def own(section: str, content: dict[str, Any]) -> str:
        evidence = OwnEvidence(id=f"E{len(own_evidence) + 1}", section=section, content=content)
        own_evidence.append(evidence)
        return evidence.id

    links: list[tuple[Match, Item, Any]] = []
    matched: list[Product] = []
    for product in environment.products or []:
        best: tuple[Verdict, Reason, Any, Item] | None = None
        for other, item in affected:
            closeness = _name_match(product, other)
            if closeness is None:
                continue
            verdict, reason, raw = _judge(product, other, closeness)
            if best is None or RANK[verdict] > RANK[best[0]]:
                best = (verdict, reason, {"vendor": other.vendor, "names": other.names, "statement": raw}, item)
        if best is None:
            continue
        verdict, reason, raw, item = best
        match = Match(
            product=product,
            verdict=verdict,
            reason=reason,
            evidence=[own("products", product.model_dump(exclude_none=True))],
        )
        links.append((match, item, raw))
        if verdict != "no_match":
            matched.append(product)

    if matched:
        scope = {w for p in matched for t in (p.product, p.vendor, p.exposure) if t for w in _words(t) if len(w) > 2}
        for control in environment.controls or []:
            targets = {w for t in control.applies_to for w in _words(t)}
            if not targets or targets & (scope | {"all", "alle", "alles"}):
                own("controls", control.model_dump(exclude_none=True))
        deadlines = environment.policies and environment.policies.patch_deadline_days
        if deadlines:
            own("policies", {"patch_deadline_days": deadlines.model_dump(exclude_none=True)})
        if environment.notes:
            own("notes", {"notes": environment.notes})
    for detection in environment.detection or []:
        own("detection", detection.model_dump(exclude_none=True))

    verdict_all: Verdict = max((m.verdict for m, _, _ in links), key=lambda v: RANK[v], default="no_match")
    return MatchResult(verdict_all, [m for m, _, _ in links], own_evidence), links
