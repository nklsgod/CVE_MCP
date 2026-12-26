import logging
from pathlib import Path

import pytest

from threat_intel_mcp import environment as env_module
from threat_intel_mcp.settings import Settings

from .conftest import CVE, NVD, CVE_ORG, TEST_CONFIG

pytestmark = pytest.mark.anyio


@pytest.fixture
def run(call, tmp_path):
    """Write an environment file and call a tool with it."""
    path = tmp_path / "environment.yaml"

    async def go(text: str | None, tool="match_environment", **args):
        if text is not None:
            path.write_text(text, encoding="utf-8")
        settings = Settings(environment_file=path, config=TEST_CONFIG)
        result = await call(tool, settings, cve_id=CVE, **args)
        assert not result.is_error, result.content
        return result.structured_content

    return go


SECRETS = ["ZZVENDOR", "ZZNOTE", "ZZCONTROL", "ZZSIEM", "ZZLANG", "ZZPOLICY", "ZZUNRELATED", "7731", "zzexposure"]
FULL = """
products:
  - {vendor: Apache, product: Log4j2, version: "2.14.1", count: 7731, exposure: internet, note: ZZNOTE}
  - {vendor: ZZVENDOR, product: ZZUNRELATED, version: "9.9"}
controls:
  - {name: ZZCONTROL, applies_to: [internet], note: ZZPOLICY}
  - {name: Other control, applies_to: [ZZUNRELATED]}
detection:
  - {tool: ZZSIEM, query_language: ZZLANG}
policies: {patch_deadline_days: {critical: 7}}
notes: ZZNOTE general
"""


async def test_no_environment_data_leaves_the_machine(run, web, caplog, capfd):
    caplog.set_level(logging.INFO)
    data = await run(FULL, "research_cve", include_environment=True)
    assert data["environment"]["result"] == "affected_per_own_data"

    def leaks(text: str) -> list[str]:
        return [s for s in SECRETS if s.lower() in text.lower()]

    sent = [f"{r.method} {r.url} {dict(r.headers)} {r.content!r}" for r in web.requests]
    assert len(sent) > 10
    assert leaks("\n".join(sent)) == []
    cached = "\n".join(k + v.url + v.body.decode("utf-8", "replace") for k, (_, v) in web.client._cache.items())
    assert cached and leaks(cached) == []
    output = capfd.readouterr()
    assert leaks(caplog.text + output.out + output.err) == []

    # The requests are the same without any environment.
    with_environment = sorted(str(r.url) for r in web.requests)
    web.requests.clear()
    await run(None, "research_cve", include_environment=False)
    assert sorted(str(r.url) for r in web.requests) == with_environment


async def test_file_is_not_read_unless_requested(run, monkeypatch):
    def fail(path):
        raise AssertionError("environment was read")

    monkeypatch.setattr(env_module, "load_environment", fail)
    data = await run(FULL, "research_cve")
    assert data["environment"]["state"] == "not_requested" and data["environment"]["own_evidence"] == []


async def test_unexpected_errors_do_not_log_own_data(run, monkeypatch, caplog):
    def fail(*args):
        raise RuntimeError("ZZNOTE")

    monkeypatch.setattr(env_module, "match_environment", fail)
    data = await run(FULL)
    assert data["environment"]["state"] == "invalid"
    assert "ZZNOTE" not in caplog.text + str(data)


async def test_match_returns_only_relevant_entries_with_evidence(run):
    data = await run(FULL)
    env = data["environment"]
    assert env["state"] == "checked"
    [match] = env["matches"]
    assert match["verdict"] == "affected_per_own_data" and match["reason"]
    own, external = match["evidence"]
    quoted = next(e for e in data["evidence"] if e["id"] == external)
    assert "2.15.0" in quoted["untrusted_excerpt"]
    assert own == "E1" and env["own_evidence"][0]["content"]["count"] == 7731
    assert {e["label"] for e in env["own_evidence"]} == {"own statement"}
    assert "ZZUNRELATED" not in str(env) and "Other control" not in str(env)


@pytest.mark.parametrize(
    ("product", "verdict"),
    [
        ('{product: Log4j2, version: "2.14.1"}', "affected_per_own_data"),
        ("{vendor: Apache, product: Log4j2}", "possibly_affected"),
        ('{vendor: Apache, product: Log4j2, version: "2.14.1-1ubuntu1"}', "possibly_affected"),
        ('{vendor: Debian, product: Log4j2, version: "2.14.1"}', "possibly_affected"),
        ('{vendor: Apache, product: Log4j, version: "2.14.1"}', "possibly_affected"),
        ('{vendor: Apache, product: Log4j2, version: "2.17.1"}', "no_match"),
    ],
)
async def test_verdicts(run, product, verdict):
    env = (await run(f"products: [{product}]"))["environment"]
    assert env["result"] == verdict and env["matches"][0]["reason"]


async def test_no_match_never_means_not_affected(run):
    env = (await run("products: [{product: Tomcat, version: '9'}]"))["environment"]
    assert env["result"] == "no_match" and env["matches"] == []
    assert "does not mean the environment is not affected" in env["note"]


async def test_no_cve_data(run, web):
    web.absent()
    env = (await run(FULL))["environment"]
    assert env["state"] == "no_cve_data" and env["result"] is None and env["matches"] == []


async def test_missing_file(call, run, tmp_path, monkeypatch):
    assert (await run(None))["environment"]["errors"] == ["file not found"]
    monkeypatch.chdir(tmp_path)
    data = (await call("match_environment")).structured_content
    assert data["environment"]["state"] == "not_configured"


async def test_empty_file_is_valid(run):
    env = (await run("# nothing yet\n"))["environment"]
    assert env["state"] == "checked" and env["result"] == "no_match"


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("products: [{product: a, version: 2.10}]", "products[0].version: Value error, put the version in quotes"),
        ("products: [{product: a, verson: '1'}]", "products[0].verson: unknown field"),
        ("products: [{vendor: ZZVENDOR}]", "products[0].product: Field required"),
        ("products: [{product: a, exposure: ZZVENDOR}]", "products[0].exposure: Input should be"),
        ("policies: {patch_deadline_days: {critical: soon}}", "policies.patch_deadline_days.critical: Input should"),
        ("products:\n  - product: [ZZVENDOR\n", "invalid YAML in line"),
        ("- ZZVENDOR", "file: "),
        ("a: &x [ZZVENDOR]\nb: [*x, *x]", "aliases"),
        ("notes: !!python/object/apply:os.system ['echo ZZVENDOR']", "invalid YAML"),
    ],
)
async def test_errors_name_the_field_but_not_the_value(run, text, error):
    data = await run(text, "research_cve", include_environment=True)
    env = data["environment"]
    assert env["state"] == "invalid" and error in env["errors"][0]
    assert "ZZVENDOR" not in str(env)
    assert data["facts"]  # The rest of the answer still works.


async def test_changes_apply_without_restart(web, tmp_path):
    from mcp.client.client import Client

    from threat_intel_mcp.server import build_server

    path = tmp_path / "environment.yaml"
    server = build_server(web.http(), Settings(environment_file=path, config=TEST_CONFIG))
    async with Client(server) as client:
        for version, verdict in (("2.14.1", "affected_per_own_data"), ("2.17.1", "no_match")):
            path.write_text(f"products: [{{product: Log4j2, version: '{version}'}}]")
            result = await client.call_tool("match_environment", {"cve_id": CVE})
            assert result.structured_content["environment"]["result"] == verdict


async def test_sensitive_notes_are_removed_from_the_answer(run):
    note = "Host 10.1.2.3, ask bob@corp.example.com, password: hunter2"
    env = (await run(f"products: [{{product: Log4j2, version: '10.0.17763.1', note: '{note}'}}]"))["environment"]
    content = env["own_evidence"][0]["content"]
    assert content["version"] == "10.0.17763.1"
    assert not any(s in content["note"] for s in ("10.1.2.3", "bob@", "hunter2"))


async def test_example_file_is_valid(run):
    example = Path(__file__).parent.parent / "environment.example.yaml"
    env = (await run(example.read_text(encoding="utf-8")))["environment"]
    assert env["state"] == "checked"


async def test_match_environment_only_asks_the_record_sources(run, web):
    await run(FULL)
    assert {r.url.host for r in web.requests} == {NVD, CVE_ORG}
