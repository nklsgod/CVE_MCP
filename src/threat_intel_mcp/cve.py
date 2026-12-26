"""Strict CVE ID validation."""

import re

_CVE_ID = re.compile(r"CVE-(?:1999|2[0-9]{3})-[0-9]{4,19}")


class InvalidCveId(ValueError):
    pass


def parse_cve_id(value: str) -> str:
    """Return the canonical CVE ID or raise. The ID is the only user input sent to sources."""
    candidate = value.strip().upper()
    if not _CVE_ID.fullmatch(candidate):
        raise InvalidCveId("Invalid CVE ID. Expected the format CVE-YYYY-NNNN, e.g. CVE-2021-44228.")
    return candidate
