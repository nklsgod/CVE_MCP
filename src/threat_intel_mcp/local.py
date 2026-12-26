"""threat-intel-local: compares CVEs with the user's own environment, only on this computer.

One-way street: public data comes in, selected by CVE ID only. Environment data is read after all
requests are finished and the HTTP client is closed. The result goes to the user's terminal or a
local file, never to a language model.
"""

import argparse
import asyncio
import locale
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .cve import InvalidCveId, parse_cve_id
from .environment import Environment, MatchResult, match_environment
from .http import Http
from .report import Collected, Report, build_report, collect
from .safe_yaml import ConfigError, load_model
from .sanitize import clean_text, json_excerpt, strip_invisible
from .settings import Settings
from .sources.base import Context, Item, SourceResult
from .sources.cisa_kev import CisaKev
from .sources.cve_org import CveOrg
from .sources.epss import Epss
from .sources.msrc import Msrc
from .sources.nvd import Nvd
from .sources.redhat import RedHat
from .sources.ubuntu import Ubuntu

SOURCES = (Nvd(), CveOrg(), Epss(), CisaKev(), Msrc(), RedHat(), Ubuntu())
FIELDS = ("cvss", "epss", "kev")
DEFAULT_FILE = Path(".threat-intel") / "environment.yaml"
MAX_CVES = 20

# --- Guard rails against accidental disclosure

SYNCED = ("onedrive", "dropbox", "google drive", "googledrive", "icloud", "mobile documents", "nextcloud", "owncloud")
PROJECT_MARKERS = (".git", ".mcp.json", ".vscode", ".claude")


class Refused(Exception):
    """The program stops, because data could leave the computer."""


def check_location(path: Path) -> None:
    """Refuse places that are synced to a cloud or that AI assistants read."""
    path = path.expanduser().resolve()
    for folder in path.parents:
        if folder.name.lower().startswith(SYNCED):
            raise Refused("synced", folder.name)
        # Editors and assistants also keep settings such as ~/.claude in the home directory itself.
        if folder != Path.home().resolve() and any((folder / m).exists() for m in PROJECT_MARKERS):
            raise Refused("project")


def check_terminal(env: Mapping[str, str], interactive: bool) -> None:
    """Refuse terminals whose content an AI assistant reads. A guard rail, not a security boundary."""
    if env.get("CLAUDECODE") or env.get("TERM_PROGRAM") == "vscode" or not interactive:
        raise Refused("terminal")


# --- Texts

TEXT: dict[str, dict[str, str]] = {
    "en": {
        "title": "Local report",
        "private": "Contains data about your environment. Do not paste it into an AI chat.",
        "affected_per_own_data": "AFFECTED according to your data",
        "possibly_affected": "POSSIBLY AFFECTED",
        "no_match": "NO MATCH in the maintained data. This does not mean that you are not affected.",
        "no_cve_data": "NOT COMPARABLE: no source lists affected products for this CVE.",
        "in_range": "product and version are in an affected range",
        "no_version": "the product matches, but you entered no version",
        "outside_ranges": "the product matches, but the version is outside the listed ranges",
        "unclear_own_version": "your version format cannot be compared reliably, e.g. a package with a backported fix",
        "unclear_source": "the version data of the source allows no clear answer",
        "similar_name": "the version is in range, but the product name is only similar",
        "conditional": "only affected together with a second component",
        "result": "Result", "urgency": "Urgency", "matches": "Your products", "deadline": "Deadline",
        "controls": "Your controls that apply here", "gaps": "Gaps", "vendor": "Named by vendors",
        "detection": "Your detection tools", "notes": "Your notes", "sources": "Sources",
        "failed": "Failed", "skipped": "Not queried", "days": "days", "own": "own statement", "conflict": "Conflict",
        "actively_exploited": "actively exploited", "critical": "critical", "high": "high", "medium": "medium",
        "low": "low", "unknown": "unknown", "not_found": "Neither NVD nor CVE.org has a record for this ID.",
        "controls_note": "Whether they stop this attack is not checked.",
        "gap_version": "{0}: no version entered", "gap_control": "{0}: no control entered that applies",
        "gap_deadline": "no patch deadline entered for this urgency", "none": "none", "not_documented": "not documented",
        "refused_synced": "Refused: '{0}' looks like a folder that is synced to a cloud. Use a local folder.",
        "refused_project": "Refused: this is a project folder, and AI assistants in editors can read it. "
        "Use a folder outside of projects, by default .threat-intel in your home directory.",
        "refused_terminal": "Refused: an AI assistant may read this terminal. Run the command yourself in a separate "
        "terminal window outside the editor.",
        "file_error": "The environment file has errors ({0}):", "written": "Written to {0}",
    },
    "de": {
        "title": "Lokaler Bericht",
        "private": "Enthält Daten über deine Umgebung. Nicht in einen KI-Chat kopieren.",
        "affected_per_own_data": "BETROFFEN laut deinen Angaben",
        "possibly_affected": "MÖGLICHERWEISE BETROFFEN",
        "no_match": "KEIN TREFFER in den gepflegten Daten. Das heißt nicht, dass du nicht betroffen bist.",
        "no_cve_data": "NICHT VERGLEICHBAR: Keine Quelle nennt betroffene Produkte zu dieser CVE.",
        "in_range": "Produkt und Version liegen in einem betroffenen Bereich",
        "no_version": "das Produkt passt, aber du hast keine Version eingetragen",
        "outside_ranges": "das Produkt passt, aber die Version liegt außerhalb der genannten Bereiche",
        "unclear_own_version": "das Format deiner Version ist nicht sicher vergleichbar, z. B. Paket mit Backport-Fix",
        "unclear_source": "die Versionsangaben der Quelle erlauben keine klare Antwort",
        "similar_name": "die Version passt, aber der Produktname ist nur ähnlich",
        "conditional": "nur zusammen mit einer zweiten Komponente betroffen",
        "result": "Ergebnis", "urgency": "Dringlichkeit", "matches": "Deine Produkte", "deadline": "Frist",
        "controls": "Deine Schutzmaßnahmen, die hier gelten", "gaps": "Lücken", "vendor": "Von Herstellern genannt",
        "detection": "Deine Erkennungswerkzeuge", "notes": "Deine Notizen", "sources": "Quellen",
        "failed": "Fehlgeschlagen", "skipped": "Nicht abgefragt", "days": "Tage", "own": "eigene Angabe",
        "conflict": "Widerspruch", "actively_exploited": "aktiv ausgenutzt", "critical": "kritisch", "high": "hoch",
        "medium": "mittel", "low": "niedrig", "unknown": "unbekannt",
        "not_found": "Weder NVD noch CVE.org haben einen Eintrag zu dieser ID.",
        "controls_note": "Ob sie diesen Angriff stoppen, wird nicht geprüft.",
        "gap_version": "{0}: keine Version eingetragen", "gap_control": "{0}: keine passende Schutzmaßnahme eingetragen",
        "gap_deadline": "keine Patch-Frist für diese Dringlichkeit eingetragen", "none": "keine",
        "not_documented": "nicht belegt",
        "refused_synced": "Abgebrochen: '{0}' sieht nach einem Ordner aus, der in eine Cloud synchronisiert wird. "
        "Nutze einen lokalen Ordner.",
        "refused_project": "Abgebrochen: Das ist ein Projektordner, den KI-Assistenten im Editor lesen können. "
        "Nutze einen Ordner außerhalb von Projekten, standardmäßig .threat-intel in deinem Benutzerordner.",
        "refused_terminal": "Abgebrochen: Ein KI-Assistent könnte dieses Terminal mitlesen. Führe den Befehl selbst in "
        "einem eigenen Terminalfenster außerhalb des Editors aus.",
        "file_error": "Die Umgebungsdatei hat Fehler ({0}):", "written": "Geschrieben nach {0}",
    },
}  # fmt: skip


# --- Report


@dataclass
class LocalReport:
    report: Report
    result: MatchResult | None  # None if no source lists affected products.


def compare(cve_id: str, collected: Collected, environment: Environment) -> LocalReport:
    affected = [a for _, r in collected.results for a in r.affected]
    if not affected:
        return LocalReport(build_report(cve_id, collected, expected=FIELDS), None)
    result, links = match_environment(environment, affected)
    # Quote exactly the statement behind each match. The quotes are added last, so they get the last IDs.
    quotes: dict[tuple[str, str], Item] = {}
    keys = []
    for _, item, statement in links:
        text, truncated = clean_text(json_excerpt(statement))
        keys.append((item.source, text))
        quotes.setdefault(keys[-1], replace(item, excerpt=text, truncated=truncated))
    extra = ("match", SourceResult(items=list(quotes.values())))
    report = build_report(cve_id, replace(collected, results=[*collected.results, extra]), expected=FIELDS)
    ids = dict(zip(quotes, (e.id for e in report.evidence[len(report.evidence) - len(quotes) :]), strict=True))
    for (match, _, _), key in zip(links, keys, strict=True):
        match.evidence.append(ids[key])
    return LocalReport(report, result)


def urgency(report: Report) -> tuple[str, list[str]]:
    """Known exploitation first, then the highest CVSS score. Returns the level and its evidence IDs."""
    exploited = [
        f for f in report.facts
        if (f.field == "kev" and f.value["listed"])
        or (f.field == "ssvc" and str(f.value.get("Exploitation", "")).lower() == "active")
    ]  # fmt: skip
    if exploited:
        return "actively_exploited", [e for f in exploited for e in f.evidence]
    scores = [f for f in report.facts if f.field == "cvss" and not str(f.value["version"]).startswith("2")]
    if not scores:
        return "unknown", []
    top = max(scores, key=lambda f: float(f.value["baseScore"]))
    score = float(top.value["baseScore"])
    level = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return level, top.evidence


def _own(value: Any) -> str:
    return " ".join(strip_invisible(str(value)).split())


def render(local: LocalReport, lang: str) -> str:
    t, report, result = TEXT[lang], local.report, local.result
    lines = [f"# {t['title']}: {report.cve_id}", "", f"> {t['private']}", ""]

    def section(title: str) -> None:
        lines.extend(["", f"## {t[title]}", ""])

    def cite(ids: list[str]) -> str:
        return f" [{', '.join(ids)}]" if ids else ""

    if report.status == "not_found":
        return "\n".join([*lines, t["not_found"], ""])
    lines.append(f"**{t['result']}: {t[result.verdict if result else 'no_cve_data']}**")

    level, ids = urgency(report)
    section("urgency")
    lines.append(f"- {t[level]}{cite(ids)}")
    for fact in report.facts:
        if fact.field == "cvss":
            source = fact.value.get("source")
            lines.append(f"- CVSS {fact.value['version']}: {fact.value['baseScore']} ({source}){cite(fact.evidence)}")
        elif fact.field == "epss":
            chance = fact.value["probability_30_days"]
            shown = "> 99.9%" if chance > 0.999 else f"{chance:.1%}"
            lines.append(f"- EPSS: {shown}{cite(fact.evidence)}")
    lines += [f"- {t['conflict']}: {c.field}" for c in report.conflicts if c.field != "cwe"]
    lines += [f"- {m.source}: {t['not_documented']} ({m.reason})" for m in report.not_documented]

    own = {name: [e for e in (result.own_evidence if result else []) if e.section == name]
           for name in ("controls", "policies", "detection", "notes")}  # fmt: skip
    hits = [m for m in (result.matches if result else []) if m.verdict != "no_match"]
    if result and result.matches:
        section("matches")
        for match in result.matches:
            p = match.product
            name = _own(" ".join(x for x in (p.vendor, p.product, p.version) if x))
            extra = [_own(x) for x in (p.count and f"{p.count}x", p.exposure, p.criticality, p.note) if x]
            lines.append(f"- **{name}**" + (f" ({', '.join(extra)})" if extra else ""))
            lines.append(f"  - {t[match.verdict]}: {t[match.reason]}{cite(match.evidence)}")
    if hits:
        section("deadline")
        deadlines = own["policies"][0].content["patch_deadline_days"] if own["policies"] else {}
        days = deadlines.get(level)
        if days is None and level == "actively_exploited":
            days = deadlines.get("critical")
        found = days is not None
        lines.append(f"- {days} {t['days']}{cite([own['policies'][0].id])}" if found else f"- {t['not_documented']}")

        section("controls")
        for control in own["controls"]:
            note = control.content.get("note")
            lines.append(f"- {_own(control.content['name'])}{': ' + _own(note) if note else ''}{cite([control.id])}")
        lines.append(f"- {t['controls_note']}" if own["controls"] else f"- {t['none']}")

        gaps = [t["gap_version"].format(_own(m.product.product)) for m in hits if m.product.version is None]
        if not own["controls"]:
            gaps += [t["gap_control"].format(_own(m.product.product)) for m in hits]
        if not found:
            gaps.append(t["gap_deadline"])
        section("gaps")
        lines += [f"- {g}" for g in gaps] or [f"- {t['none']}"]

    excerpts = {e.id: e for e in report.evidence}
    section("vendor")
    named = [f for f in report.facts if f.field in ("vendor_mitigation", "vendor_workaround", "cna_workarounds")]
    for fact in named:
        for i in fact.evidence:
            lines += [f"{excerpts[i].source} [{i}]:", ""]
            lines += [f"> {line}" for line in excerpts[i].untrusted_excerpt.split("\n")] + [""]
    if not named:
        lines.append(f"- {t['not_documented']}")

    if own["detection"]:
        section("detection")
        for entry in own["detection"]:
            lines.append(f"- {_own(' / '.join(str(v) for v in entry.content.values()))}{cite([entry.id])}")
    if own["notes"]:
        section("notes")
        lines += [f"- {_own(e.content['notes'])}{cite([e.id])}" for e in own["notes"]]

    cited = set(re.findall(r"\bS\d+\b", " ".join(re.findall(r"\[[SE\d, ]+\]", "\n".join(lines)))))
    section("sources")
    lines += [
        f"- {e.id} ({e.trust}): {e.source}, {(e.published or '-')[:10]}, {e.url}" for e in report.evidence if e.id in cited
    ]
    lines += [f"- {e.id}: {t['own']}, {e.section}" for e in (result.own_evidence if result else [])]
    lines += [f"- {t['failed']}: {s.source} ({s.reason})" for s in report.sources.failed]
    lines += [f"- {t['skipped']}: {s.source} ({s.reason})" for s in report.sources.not_queried]
    return "\n".join([*lines, ""])


# --- Program


async def download(cve_ids: list[str], settings: Settings, http: Http | None = None) -> list[tuple[str, Collected]]:
    """All network traffic of this program. It knows the CVE IDs and nothing else."""
    http = http or Http(rates={"services.nvd.nist.gov": (50 if settings.nvd_api_key else 5, 30.0)})
    try:
        return [(cve, await collect(SOURCES, cve, Context(http, settings))) for cve in cve_ids]
    finally:
        await http.aclose()


def run(argv: list[str], env: Mapping[str, str], interactive: bool, http: Http | None = None) -> int:
    system = (env.get("LC_ALL") or env.get("LANG") or locale.getlocale()[0] or "").lower()
    parser = argparse.ArgumentParser(
        prog="threat-intel-local",
        description="Compare CVEs with your own environment on this computer. Only the CVE IDs are sent to public sources.",
    )
    parser.add_argument("cve_ids", nargs="+", metavar="CVE-ID")
    parser.add_argument("--lang", choices=sorted(TEXT), default="de" if system.startswith(("de", "german")) else "en")
    parser.add_argument("--output", type=Path, help="write the report to this local file instead of the terminal")
    args = parser.parse_args(argv)
    t = TEXT[args.lang]
    file = Path(env.get("THREAT_INTEL_ENV_FILE") or Path.home() / DEFAULT_FILE).expanduser()
    try:
        check_terminal(env, interactive)
        check_location(file)
        if args.output:
            check_location(args.output)
        if len(args.cve_ids) > MAX_CVES:
            raise InvalidCveId(f"max. {MAX_CVES} CVE IDs")
        cve_ids = [parse_cve_id(c) for c in args.cve_ids]
        settings = Settings.from_env(env)
        downloads = asyncio.run(download(cve_ids, settings, http))
        # Only now, with all connections closed, is the environment read.
        environment = load_model(file, Environment)
    except Refused as exc:
        print(t[f"refused_{exc.args[0]}"].format(*exc.args[1:]), file=sys.stderr)
        return 2
    except InvalidCveId as exc:
        print(exc, file=sys.stderr)
        return 2
    except ConfigError as exc:
        print(t["file_error"].format(file), *(f"- {e}" for e in exc.errors), sep="\n", file=sys.stderr)
        return 2
    text = "\n".join(render(compare(cve, collected, environment), args.lang) for cve, collected in downloads)
    if args.output:
        descriptor = os.open(args.output.expanduser(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        print(t["written"].format(args.output))
    else:
        print(text)
    return 0


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(run(sys.argv[1:], os.environ, sys.stdin.isatty() and sys.stdout.isatty()))


if __name__ == "__main__":
    main()
