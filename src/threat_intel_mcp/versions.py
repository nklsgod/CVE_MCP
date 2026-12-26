"""Local comparison of a product version with the ranges that sources publish.

Every function answers True, False or None. None means "cannot tell" and is never turned into
"not affected".
"""

import re
from dataclasses import dataclass, field
from typing import Any

_VERSION = re.compile(
    r"v?(?P<release>\d+(?:\.\d+)*)"
    r"(?:(?P<letter>[a-z])|[-_.]?(?P<word>alpha|beta|rc|cr|pre|preview|dev|p|patch|update)[-_.]?(?P<number>\d*))?"
)
_PRE = {"dev": -5, "pre": -4, "preview": -4, "alpha": -3, "beta": -2, "rc": -1, "cr": -1}
_ANY = {"*", "all", "any", "unspecified", "n/a", "-", "", "unknown", "0"}

Key = tuple[tuple[int, ...], int, int]


def parse_version(text: str) -> Key | None:
    """Sort key, or None for anything ambiguous such as distribution packages with backports."""
    match = _VERSION.fullmatch(text.strip().lower()) if len(text) <= 60 else None
    if not match:
        return None
    release = [int(p) for p in match["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    if match["letter"]:  # OpenSSL style: 1.1.1k comes after 1.1.1.
        return tuple(release), 1, ord(match["letter"])
    if match["word"]:
        return tuple(release), _PRE.get(match["word"], 1), int(match["number"] or 0)
    return tuple(release), 0, 0


def _less_specific(version: str, boundary: str) -> bool:
    """True for "2.12" against "2.12.2": the short form may lie on either side."""
    short, long = version.strip().lower().lstrip("v"), boundary.strip().lower().lstrip("v")
    a, b = parse_version(short), parse_version(long)
    if not long.startswith(short) or a == b:
        return False
    if a and b and a[0] == b[0] and b[1] < 0:
        return False  # "2.0" clearly comes after "2.0-beta9".
    return not long[len(short)].isdigit()


def _compare(version: str, boundary: str) -> int | None:
    a, b = parse_version(version), parse_version(boundary)
    if a is None or b is None or _less_specific(version, boundary):
        return None
    return (a > b) - (a < b)


@dataclass
class Range:
    """One statement of a source about versions."""

    affected: bool
    exact: str | None = None
    start: str | None = None
    start_included: bool = True
    end: str | None = None
    end_included: bool = False
    # Later status changes inside the range, as (version, affected).
    changes: list[tuple[str, bool]] = field(default_factory=list)
    unclear: bool = False
    raw: Any = None

    def status(self, version: str) -> bool | None:
        """Affected (True) or not (False) if the version is covered. LookupError if it is not covered."""
        if self.unclear:
            return None
        if self.exact is not None:
            order = _compare(version, self.exact)
            if order == 0:
                return self.affected
            # "8" may stand for the whole 8.x branch.
            if order is None or version.startswith(self.exact + "."):
                base = parse_version(re.split(r"[-+ ]", self.exact)[0])
                mine = parse_version(version)
                if order is None and base and mine and base[0] != mine[0] and not _less_specific(version, self.exact):
                    raise LookupError
                return None
            raise LookupError
        if self.start is not None:
            order = _compare(version, self.start)
            if order is None:
                return None
            if order < 0 or (order == 0 and not self.start_included):
                raise LookupError
        if self.end is not None:
            covered = self._before_end(version)
            if covered is None and not self.changes:
                return None
            if covered is False:
                raise LookupError
        status = self.affected
        for boundary, affected in self.changes:
            order = _compare(version, boundary)
            if order is None:
                return None
            if order >= 0:
                status = affected
        return status

    def _before_end(self, version: str) -> bool | None:
        assert self.end is not None
        if self.end.endswith(".*"):
            prefix, mine = parse_version(self.end[:-2]), parse_version(version)
            if not prefix or not mine or _less_specific(version, self.end[:-2]):
                return None
            size = self.end.count(".")
            head = (mine[0] + (0,) * size)[:size]
            limit = (prefix[0] + (0,) * size)[:size]
            return head <= limit if self.end_included else head < limit
        order = _compare(version, self.end)
        if order is None:
            return None
        return order < 0 or (order == 0 and self.end_included)


@dataclass
class AffectedProduct:
    vendor: str
    names: list[str]
    ranges: list[Range]
    default_affected: bool | None = None
    # NVD ties the product to a second component, e.g. firmware to its hardware.
    conditional: bool = False
    raw: Any = None

    def status(self, version: str) -> tuple[bool | None, Any]:
        """Return (status, the source statement it rests on). A definite range wins over an unclear one."""
        unclear = None
        for item in self.ranges:
            try:
                status = item.status(version)
            except LookupError:
                continue
            if status is None:
                unclear = unclear or item
            else:
                return status, item.raw
        if unclear or not self.ranges or parse_version(version) is None:
            return None, unclear.raw if unclear else self.raw
        return bool(self.default_affected), self.raw


def split_cpe(criteria: str) -> list[str]:
    parts = [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", criteria)]
    return parts + ["*"] * (13 - len(parts))


def from_cpe_match(match: dict[str, Any], *, conditional: bool) -> AffectedProduct:
    cpe = split_cpe(match["criteria"])
    version, update = cpe[5], cpe[6]
    start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
    end = match.get("versionEndIncluding") or match.get("versionEndExcluding")
    if version not in ("*", "-"):
        exact = version if update in ("*", "-") else f"{version}-{update}"
        item = Range(True, exact=exact, raw=match)
    elif start or end:
        item = Range(
            True,
            start=start,
            start_included="versionStartIncluding" in match,
            end=end,
            end_included="versionEndIncluding" in match,
            raw=match,
        )
    else:
        item = Range(True, unclear=True, raw=match)
    return AffectedProduct(cpe[3], [cpe[4]], [item], conditional=conditional, raw=match)


def _from_expression(text: str, affected: bool, raw: Any) -> Range:
    """Some records put an expression like ">= 1.0, < 2.3" into the version field."""
    item = Range(affected, raw=raw)
    for part in text.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|=)\s*([\w.\-]{1,40})\s*", part)
        if not match:
            return Range(affected, unclear=True, raw=raw)
        operator, version = match.groups()
        if operator == "=":
            item.exact = version
        elif operator.startswith(">"):
            item.start, item.start_included = version, operator == ">="
        else:
            item.end, item.end_included = version, operator == "<="
    return item


def from_cve_record(entry: dict[str, Any]) -> AffectedProduct:
    ranges = []
    for item in entry.get("versions", []):
        if item.get("versionType") == "git":
            continue  # Commit hashes cannot be compared with a version.
        affected = item.get("status") == "affected"
        version = str(item.get("version", ""))
        end = item.get("lessThanOrEqual") or item.get("lessThan")
        if item.get("status") not in ("affected", "unaffected"):
            ranges.append(Range(True, unclear=True, raw=item))
        elif end:
            start = None if version.lower() in _ANY else version
            if end in ("*", "unspecified"):
                end = None
            changes = [(str(c["at"]), c["status"] == "affected") for c in item.get("changes", [])]
            included = "lessThanOrEqual" in item
            ranges.append(
                Range(affected, start=start, end=end, end_included=included, changes=changes, raw=item)
            )
        elif re.match(r"\s*[<>=]", version):
            ranges.append(_from_expression(version, affected, item))
        elif version.lower() in _ANY:
            ranges.append(Range(affected, unclear=True, raw=item))
        else:
            ranges.append(Range(affected, exact=version, raw=item))
    names = [str(entry[k]) for k in ("product", "packageName") if entry.get(k)]
    default = {"affected": True, "unaffected": False}.get(entry.get("defaultStatus", ""))
    raw = {k: entry[k] for k in ("vendor", "product", "packageName", "defaultStatus") if k in entry}
    return AffectedProduct(str(entry.get("vendor", "")), names, ranges, default_affected=default, raw=raw)
