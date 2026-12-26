"""The environment stays on this computer: the server cannot see it, and the local program never sends it."""

import logging
import subprocess
import sys
from pathlib import Path

import pytest

from threat_intel_mcp import local
from threat_intel_mcp.http import Http

from .conftest import CVE, CVE_ORG, EPSS, KEV, MSRC, NVD, OSV, REDHAT

ROOT = Path(__file__).parent.parent
SECRETS = ["ZZVENDOR", "ZZNOTE", "ZZCONTROL", "ZZSIEM", "ZZLANG", "ZZPOLICY", "ZZUNRELATED", "7731"]
FULL = """
products:
  - {vendor: Apache, product: Log4j2, version: "2.14.1", count: 7731, exposure: internet, note: ZZNOTE}
  - {vendor: ZZVENDOR, product: ZZUNRELATED, version: "9.9"}
controls:
  - {name: ZZCONTROL, applies_to: [internet], note: ZZPOLICY}
  - {name: Other control, applies_to: [ZZUNRELATED]}
detection:
  - {tool: ZZSIEM, query_language: ZZLANG}
policies: {patch_deadline_days: {critical: 7, actively_exploited: 2}}
notes: ZZNOTE general
"""


def leaks(text: str) -> list[str]:
    return [s for s in SECRETS if s.lower() in text.lower()]


# --- The MCP server


def test_server_process_never_loads_the_environment_code():
    code = "import sys, threat_intel_mcp.__main__; print([m for m in sys.modules if m.startswith('threat_intel_mcp')])"
    loaded = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert "threat_intel_mcp.server" in loaded
    assert "threat_intel_mcp.environment" not in loaded and "threat_intel_mcp.local" not in loaded


@pytest.mark.anyio
async def test_server_ignores_an_existing_environment_file(call, tmp_path, monkeypatch, capfd):
    path = tmp_path / "environment.yaml"
    path.write_text(FULL)
    (tmp_path / ".threat-intel").mkdir()
    (tmp_path / ".threat-intel" / "environment.yaml").write_text(FULL)
    monkeypatch.setenv("THREAT_INTEL_ENV_FILE", str(path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    opened = []
    sys.addaudithook(lambda event, args: opened.append(str(args[0])) if event == "open" else None)
    for tool in ("get_cve_facts", "get_advisories", "find_exploits", "search_community", "research_cve"):
        result = await call(tool)
        assert not result.is_error and leaks(result.model_dump_json()) == []
    assert not [f for f in opened if "environment.yaml" in f]
    # The environment is not even accepted as an input.
    refused = await call("research_cve", cve_id=CVE, include_environment=True)
    assert "environment" not in (refused.structured_content or {})
    output = capfd.readouterr()
    assert leaks(output.out + output.err) == []


def test_client_configurations_do_not_pass_the_file():
    for name in (".mcp.json", ".vscode/mcp.json", ".env.example"):
        assert "THREAT_INTEL_ENV_FILE" not in (ROOT / name).read_text()


# --- The local program


@pytest.fixture
def run(web, tmp_path, capsys):
    """Run the local program like a person in their own terminal."""
    path = tmp_path / "environment.yaml"

    def go(text: str | None = FULL, *args: str, lang="en", code=0, **env: str) -> str:
        if text is not None:
            path.write_text(text, encoding="utf-8")
        web.client = web.http()
        env = {"THREAT_INTEL_ENV_FILE": str(path), **env}
        assert local.run([CVE, "--lang", lang, *args], env, True, web.client) == code
        output = capsys.readouterr()
        return output.out if code == 0 else output.err

    return go


def test_local_program_sends_nothing_but_the_cve_id(run, web, caplog):
    caplog.set_level(logging.DEBUG)
    report = run()
    assert "AFFECTED according to your data" in report and "ZZCONTROL" in report  # It was really used.
    sent = [f"{r.method} {r.url} {dict(r.headers)} {r.content!r}" for r in web.requests]
    assert {r.url.host for r in web.requests} == {NVD, CVE_ORG, EPSS, KEV, MSRC, REDHAT, OSV}
    assert leaks("\n".join(sent)) == [] and leaks(caplog.text) == []
    assert leaks("".join(k + f.body.decode() for k, (_, f) in web.client._cache.items())) == []
    before = [str(r.url) for r in web.requests]
    web.requests.clear()
    run("products: []")
    assert sorted(str(r.url) for r in web.requests) == sorted(before)


def test_file_is_read_after_the_connection_is_closed(run, monkeypatch):
    events = []
    close, load = Http.aclose, local.load_model

    async def closing(self):
        events.append("closed")
        await close(self)

    monkeypatch.setattr(Http, "aclose", closing)
    monkeypatch.setattr(local, "load_model", lambda *a: events.append("read") or load(*a))
    run()
    assert events == ["closed", "read"]


@pytest.mark.parametrize(
    ("env", "interactive"), [({"CLAUDECODE": "1"}, True), ({"TERM_PROGRAM": "vscode"}, True), ({}, False)]
)
def test_refuses_terminals_that_an_assistant_can_read(web, tmp_path, capsys, env, interactive):
    path = tmp_path / "environment.yaml"
    path.write_text(FULL)
    code = local.run([CVE, "--lang", "en"], {"THREAT_INTEL_ENV_FILE": str(path), **env}, interactive, web.http())
    output = capsys.readouterr()
    assert code == 2 and output.out == "" and "Refused" in output.err and web.requests == []


@pytest.mark.parametrize("marker", [".git", ".mcp.json", ".vscode", ".claude"])
def test_refuses_project_folders(run, web, tmp_path, marker):
    (tmp_path / marker).mkdir()
    assert "project folder" in run(code=2) and web.requests == []


@pytest.mark.parametrize("folder", ["OneDrive - Example Corp", "Dropbox", "iCloudDrive", "Nextcloud"])
def test_refuses_synced_folders_for_input_and_output(run, web, tmp_path, folder):
    synced = tmp_path / folder / "sub"
    synced.mkdir(parents=True)
    (synced / "environment.yaml").write_text(FULL)
    assert "synced" in run(None, code=2, THREAT_INTEL_ENV_FILE=str(synced / "environment.yaml"))
    assert "synced" in run(FULL, "--output", str(synced / "report.md"), code=2)
    assert web.requests == [] and not (synced / "report.md").exists()


def test_output_file_is_private(run, tmp_path):
    target = tmp_path / "report.md"
    assert "ZZNOTE" not in run(FULL, "--output", str(target))
    assert "ZZNOTE" in target.read_text(encoding="utf-8")
    if sys.platform != "win32":
        assert target.stat().st_mode & 0o077 == 0


def test_report_shows_relevant_entries_with_evidence(run):
    report = run()
    assert "2 days [E3]" in report and "actively exploited" in report
    assert "ZZUNRELATED" not in report and "Other control" not in report
    assert "formatMsgNoLookups" in report
    listed = report.split("## Sources")[1]
    for evidence_id in ("S1", "E1", "E2", "E3", "E4", "E5"):
        assert evidence_id == "S1" or f"- {evidence_id}:" in listed
    german = run(lang="de")
    assert "BETROFFEN laut deinen Angaben" in german and "eigene Angabe" in german


@pytest.mark.parametrize(
    ("product", "expected"),
    [
        ('{product: Log4j2, version: "2.14.1"}', "AFFECTED according to your data"),
        ("{vendor: Apache, product: Log4j2}", "you entered no version"),
        ('{vendor: Apache, product: Log4j2, version: "2.14.1-1ubuntu1"}', "cannot be compared reliably"),
        ('{vendor: Debian, product: Log4j2, version: "2.14.1"}', "only similar"),
        ('{vendor: Apache, product: Log4j, version: "2.14.1"}', "only similar"),
        ('{vendor: Apache, product: Log4j2, version: "2.17.1"}', "outside the listed ranges"),
        ("{product: Tomcat, version: '9'}", "This does not mean that you are not affected"),
    ],
)
def test_verdicts(run, product, expected):
    assert expected in run(f"products: [{product}]")


def test_gaps(run):
    report = run("products: [{product: Log4j2}]")
    assert "no version entered" in report and "no control entered" in report and "no patch deadline" in report


def test_unknown_cve_and_failed_sources(run, web):
    web.routes[REDHAT] = OSError("down")
    assert "AFFECTED" in run()
    web.absent()
    assert "Neither NVD nor CVE.org" in run()


def test_terminal_codes_in_fetched_text_are_removed(run, web):
    web.routes[REDHAT]["mitigation"]["value"] = "\x1b]0;evil\x07\x1b[2Jtext"
    assert "\x1b" not in run() and "\x07" not in run()


def test_empty_file_and_example_are_valid(run):
    assert "NO MATCH" in run("# nothing yet\n")
    assert "Result" in run((ROOT / "environment.example.yaml").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (None, "file not found"),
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
def test_errors_name_the_field_but_not_the_value(run, text, error):
    message = run(text, code=2)
    assert error in message and "ZZVENDOR" not in message


def test_invalid_cve_id(web, capsys):
    assert local.run([CVE, "nonsense"], {}, True, web.http()) == 2
    assert "Invalid CVE ID" in capsys.readouterr().err and web.requests == []
