"""The user's own environment and its match with a CVE.

Everything here runs locally, after all requests are finished, and never gets an HTTP client.
Environment data may only go into the answer, never into requests, logs or the cache. Tests check
that.
"""

import re
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from .safe_yaml import ConfigError, load_model
from .sources.base import Item
from .versions import AffectedProduct, parse_version

DEFAULT_FILE = Path("environment.yaml")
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


class Match(BaseModel):
    verdict: Verdict
    reason: str
    evidence: list[str] = Field(description="E = own statement, S = external source")


class EnvironmentReport(BaseModel):
    state: Literal["not_requested", "not_configured", "invalid", "no_cve_data", "checked"]
    result: Verdict | None = Field(default=None, description="no_match never means 'not affected'")
    note: str
    matches: list[Match] = []
    own_evidence: list[OwnEvidence] = []
    errors: list[str] = []


def load_environment(path: Path | None) -> Environment | None:
    """Read the file on every call, so changes apply without a restart. None if there is no file."""
    if path is None and not DEFAULT_FILE.exists():
        return None
    return load_model(path or DEFAULT_FILE, Environment)


# --- Redaction: a safety net for data the README asks users to leave out.

_SENSITIVE = [
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "e-mail address"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "IP address"),
    (re.compile(r"(?i)\b(?:password|passwort|kennwort|secret|token|api[_-]?key)\s*[:=]\s*\S+"), "credential"),
]


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        # A four-part version such as 10.0.17763.1 looks like an IP address.
        return {k: v if k == "version" else _redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        for pattern, name in _SENSITIVE:
            value = pattern.sub(f"[{name} removed]", value)
    return value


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


def _judge(own: Product, other: AffectedProduct, closeness: str) -> tuple[Verdict, str, Any]:
    if own.version is None:
        return "possibly_affected", "The product matches, but no version is maintained.", other.raw
    status, raw = other.status(own.version)
    if status is False:
        return "no_match", "The product matches, but the version is outside the ranges the source lists.", raw
    if status is None:
        if parse_version(own.version) is None:
            why = "the version format cannot be compared reliably (e.g. distribution packages with backports)"
        else:
            why = "the source's version data does not allow a clear answer"
        return "possibly_affected", f"The product matches, but {why}.", raw
    if closeness == "similar":
        return "possibly_affected", "The version is in an affected range, but the product name is only similar.", raw
    if other.conditional:
        return "possibly_affected", "In an affected range, but only together with a second component.", raw
    return "affected_per_own_data", "Product and version are in an affected range.", raw


NOTES: dict[Verdict, str] = {
    "affected_per_own_data": "Affected according to the maintained data.",
    "possibly_affected": "Possibly affected. See the reason for each entry.",
    "no_match": "No match in the maintained data. This does not mean the environment is not affected.",
}


def match_environment(
    environment: Environment, affected: list[tuple[AffectedProduct, Item]]
) -> tuple[EnvironmentReport, list[tuple[Match, Item, Any]]]:
    """Return the report and, per match, the external item and statement it rests on."""
    if not affected:
        note = "No source delivered affected products for this CVE, so nothing could be compared."
        return EnvironmentReport(state="no_cve_data", note=note), []

    own_evidence: list[OwnEvidence] = []

    def own(section: str, content: dict[str, Any]) -> str:
        evidence = OwnEvidence(id=f"E{len(own_evidence) + 1}", section=section, content=_redact(content))
        own_evidence.append(evidence)
        return evidence.id

    links: list[tuple[Match, Item, Any]] = []
    matched: list[Product] = []
    for product in environment.products or []:
        best: tuple[Verdict, str, Any, Item] | None = None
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

    result: Verdict = max((m.verdict for m, _, _ in links), key=lambda v: RANK[v], default="no_match")
    note = NOTES[result] if environment.products else "No products are maintained. " + NOTES["no_match"]
    report = EnvironmentReport(
        state="checked", result=result, note=note, matches=[m for m, _, _ in links], own_evidence=own_evidence
    )
    return report, links


def check_environment(
    path: Path | None, affected: list[tuple[AffectedProduct, Item]]
) -> tuple[EnvironmentReport, list[tuple[Match, Item, Any]]]:
    try:
        environment = load_environment(path)
        if environment is None:
            note = "No environment file is configured (THREAT_INTEL_ENV_FILE). The analysis has no environment part."
            return EnvironmentReport(state="not_configured", note=note), []
        return match_environment(environment, affected)
    except ConfigError as exc:
        return EnvironmentReport(state="invalid", note="The environment file has errors.", errors=exc.errors), []
    except Exception as exc:
        # Never let it propagate: the SDK would log the traceback, which may contain own data.
        note = f"The environment could not be compared (internal error: {type(exc).__name__})."
        return EnvironmentReport(state="invalid", note=note), []
