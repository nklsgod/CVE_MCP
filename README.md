# threat-intel-mcp

[Deutsch](README.de.md)

An MCP server for security analysts. Enter a CVE and get a cited analysis: how it is exploited, what an attacker needs, which compensating controls exist, whether it is actively exploited, and, if you want, what it means for your own environment.

The server only collects evidence. The language model in your client (GitHub Copilot or Claude Code) writes the analysis. All tools are read-only, the server talks over stdio, opens no port and calls no language model itself.

## Setup

You need [uv](https://docs.astral.sh/uv/getting-started/installation/). It also installs a suitable Python (3.11 or newer).

| System | Install uv |
|---|---|
| Windows (PowerShell) | `winget install --id=astral-sh.uv -e` |
| macOS | `brew install uv` |
| Linux | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |

Then, on every system:

```
git clone <URL of this repository>
cd <folder>
uv sync --no-dev
```

No key and no further file is needed. Without uv: `python -m venv .venv`, activate it, run `pip install .` and use `threat-intel-mcp` as the command in the client configuration. This does not pin indirect dependencies.

### Claude Code

Start `claude` in the project folder and approve the server from `.mcp.json`. `/mcp` shows its status. To use it in all projects:

```
claude mcp add --scope user threat-intel -- uv run --frozen --no-dev --directory /path/to/folder threat-intel-mcp
```

### GitHub Copilot in VS Code

Open the project folder in VS Code, trust it and use the chat in agent mode. **MCP: List Servers** shows the server.

Two files are included, because VS Code is changing its format ([documentation](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration)):

- `.mcp.json` is what the current Copilot harness reads. Claude Code uses the same file.
- `.vscode/mcp.json` is for the older "Local" harness, which VS Code will remove in February 2027. If the server shows up twice, disable one entry.

If VS Code runs on Windows and the project in WSL, use the same side for both. A `.venv` created on one side does not work on the other.

In companies, an administrator may have to allow MCP servers for Copilot.

## Use

Example questions:

- "Analyse CVE-2021-44228."
- "Which workarounds does the vendor name for CVE-2020-1350?"
- "Are there public exploits for CVE-2024-3094?"
- "What does CVE-2021-44228 mean for my environment?"

The prompt `analyze_cve` produces a fixed format with eight sections. In Claude Code:

```
/mcp__threat-intel__analyze_cve CVE-2021-44228 true German
```

The arguments are the CVE, whether to use your environment (optional) and the language (optional).

| Tool | Purpose |
|---|---|
| `research_cve` | Everything in one call, optionally with your environment |
| `get_cve_facts` | NVD, CVE.org, CVSS, CWE, EPSS, CISA KEV, SSVC |
| `get_advisories` | Microsoft, Red Hat, Ubuntu, plus advisory links |
| `find_exploits` | Exploit-DB, Nuclei, GitHub: metadata and links only, never code |
| `search_community` | Hacker News, Bluesky, Mastodon, X, Reddit, RSS feeds |
| `match_environment` | Compares a CVE with your environment file |

See a [real example report](docs/test-report-CVE-2021-44228.md) (German).

### How to read the evidence

Every statement cites IDs. `S1` is an external source, `E1` your own statement.

| Level | Meaning |
|---|---|
| A | Vendor or authority. CVE.org records count as A, even if a third party wrote them |
| B | Known security firm or researcher |
| C | Community. Statements that rest only on C are marked as unconfirmed |

`url` is the address the server really fetched, often a JSON API. `item_url` is the page of a single entry, for example a post. If a source returns only an ID, the server builds this link from it and sets `item_url_derived`.

## Your environment (optional)

1. Copy `environment.example.yaml` to `environment.yaml` in the project folder. Git ignores this file. For another place, set `THREAT_INTEL_ENV_FILE`.
2. Enter your products, controls, detection tools and patch deadlines. Every field is optional. Put versions in quotes, because YAML turns `2.10` into `2.1`.
3. Changes apply without a restart. Errors are reported with the field name.

| Result | Meaning |
|---|---|
| Affected according to your data | Product and version are in an affected range |
| Possibly affected | For example, the version is missing, the name is only similar, or a distribution package may contain a backported fix |
| No match in the maintained data | **Not** the same as "not affected": your list may be incomplete or use another name |

> **Privacy:** The comparison runs on your computer. Nothing from this file is sent to the sources, search engines, logs or the cache. But the relevant entries **are returned to the language model of your client**, and so to its provider. Do not enter host names, IP addresses, names of people or credentials. The server removes recognisable IP addresses, e-mail addresses and passwords from the answer, but this is only a safety net.

## Keys (optional)

Set keys as environment variables of your operating system and restart the client. The server does not read `.env` by itself. `.env.example` lists all names. Never write keys into `.mcp.json` or `.vscode/mcp.json`.

| Variable | Purpose |
|---|---|
| `NVD_API_KEY` | 50 instead of 5 NVD requests per 30 seconds |
| `THREAT_INTEL_GITHUB_TOKEN` | Higher search limit. A token without any permission is enough |
| `MASTODON_TOKEN` | Mastodon search, scope `read:search` |
| `X_BEARER_TOKEN` | X search. Also needs `x: true` in the configuration |
| `REDDIT_CLIENT_ID`, `REDDIT_CLIENT_SECRET` | Reddit search. Also needs `reddit: true` and an app approved by Reddit |

A source without its key is skipped and reported as not queried.

**X costs money:** [USD 0.005 per post read](https://docs.x.com/x-api/getting-started/pricing) as of December 2026. The server reads 10 posts per query, 20 at most, and caches the result for 12 hours while it runs.

To switch sources or feeds on and off, copy `config.example.yaml` to `config.yaml`, set `THREAT_INTEL_CONFIG_FILE` to its path and restart the server.

## Security

- **Outgoing requests:** HTTPS on port 443 only. The server resolves names itself, blocks private addresses, and connects to exactly the address it checked, also after redirects. Size, time and number of requests are limited.
- **Small attack surface:** Tools accept only a CVE ID, a number of days and a yes/no switch. Manipulated text cannot use them to send data out.
- **Fetched text is untrusted:** It is labelled as data, cleaned and cut. **This lowers the risk of prompt injection but does not rule it out.** Be careful if other tools in the same chat can send data or change things, and keep their approval prompts switched on.
- **Keys** go only to their own service and never into logs or answers.

## Limits

- The analysis is written by a language model. Check important statements against the linked evidence.
- Detection rules are untested suggestions.
- Missing results prove nothing. Feeds contain only a blog's latest posts, X only the last 7 days.
- Vendor texts come only from Microsoft, Red Hat and Ubuntu. For others you get links.
- HTTP proxies are not supported yet.
- The Microsoft interface is the one behind the Security Update Guide. It works without a login, but Microsoft may change it without notice.
- Respect the terms of each source. Reddit in particular limits commercial use.

## Development

```
uv sync
uv run pytest
```

The tests use mocked responses and need no network. Each source is one module in `src/threat_intel_mcp/sources/`.

License: [Apache-2.0](LICENSE)
