import pytest

from threat_intel_mcp.versions import from_cpe_match, from_cve_record, parse_version


def test_order():
    ordered = ["1.1.1", "1.1.1k", "2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0", "2.0.1", "2.9", "2.10", "9.8p1"]
    keys = [parse_version(v) for v in ordered]
    assert None not in keys and keys == sorted(keys)
    assert parse_version("v2.0.0") == parse_version("2")


@pytest.mark.parametrize("text", ["5.4.1-1ubuntu1", "2.0.el8", "2012 R2", "", "latest", "1" * 100, "2.0b9"])
def test_ambiguous_versions_are_not_guessed(text):
    assert parse_version(text) is None


LOG4J = {
    "vendor": "Apache",
    "product": "Apache Log4j2",
    "versions": [
        {
            "version": "2.0-beta9",
            "status": "affected",
            "lessThan": "log4j-core*",
            "changes": [
                {"at": "2.3.1", "status": "unaffected"},
                {"at": "2.4", "status": "affected"},
                {"at": "2.12.2", "status": "unaffected"},
                {"at": "2.13.0", "status": "affected"},
                {"at": "2.15.0", "status": "unaffected"},
            ],
        }
    ],
}


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2.14.1", True), ("2.0", True), ("2.3", None), ("2.3.1", False), ("2.12.1", True), ("2.12.2", False),
        ("2.15", False), ("2.17.1", False), ("1.2.17", False), ("2.12", None), ("2", None), ("2.14.1-1ubuntu1", None),
    ],
)  # fmt: skip
def test_real_log4j_record_with_status_changes(version, expected):
    assert from_cve_record(LOG4J).status(version)[0] is expected


def record(*versions, **extra):
    return from_cve_record({"vendor": "v", "product": "p", "versions": list(versions), **extra})


def test_record_forms():
    exact = record({"version": "5.6.0", "status": "affected"})
    assert exact.status("5.6.0")[0] is True and exact.status("5.6.1")[0] is False
    assert record({"version": "8", "status": "affected"}).status("8.1")[0] is None  # May mean the 8.x branch.
    included = record({"version": "1.0", "status": "affected", "lessThanOrEqual": "2.0"})
    assert included.status("2.0")[0] is True and included.status("2.0.1")[0] is False
    assert record({"version": ">= 1.0, < 2.3", "status": "affected"}).status("2.2")[0] is True
    assert record({"version": ">= 1.0, < 2.3", "status": "affected"}).status("2.3")[0] is False
    for unclear in ("n/a", "unspecified", "all versions before 3"):
        assert record({"version": unclear, "status": "affected"}).status("1.0")[0] is None
    assert record().status("1.0")[0] is None


def test_linux_style_record_with_affected_default():
    linux = record(
        {"version": "1da177e4c3f4", "status": "affected", "versionType": "git", "lessThan": "abc"},
        {"version": "6.1", "status": "affected"},
        {"version": "0", "lessThan": "6.1", "status": "unaffected"},
        {"version": "6.6.30", "lessThanOrEqual": "6.6.*", "status": "unaffected"},
        defaultStatus="affected",
    )
    assert linux.status("5.10")[0] is False
    assert linux.status("6.6.29")[0] is True
    assert linux.status("6.6.31")[0] is False
    assert linux.status("6.8.1")[0] is True


def test_cpe():
    log4j = {"criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"}
    ranged = from_cpe_match({**log4j, "versionStartIncluding": "2.13.0", "versionEndExcluding": "2.15.0"}, conditional=False)
    assert ranged.status("2.14.1")[0] is True and ranged.status("2.15.0")[0] is False
    assert from_cpe_match(log4j, conditional=False).status("2.14.1")[0] is None
    beta = from_cpe_match({"criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*"}, conditional=False)
    assert beta.status("2.0-beta9")[0] is True and beta.status("2.14.1")[0] is False
