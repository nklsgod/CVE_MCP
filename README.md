# threat-intel-mcp

[Deutsch](README.de.md)

An MCP server for security analysts. Enter a CVE and get a cited analysis: how it is exploited, what an attacker needs, which compensating controls exist, and whether it is actively exploited. A separate program shows what it means for your own environment, without this data ever going to a language model.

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

For your own environment, use [`threat-intel-local`](#your-environment-stays-on-your-computer) instead of the chat.

The prompt `analyze_cve` produces a fixed format with seven sections. In Claude Code:

```
/mcp__threat-intel__analyze_cve CVE-2021-44228 German
```

The arguments are the CVE and the language (optional).

| Tool | Purpose |
|---|---|
| `research_cve` | Everything in one call |
| `get_cve_facts` | NVD, CVE.org, CVSS, CWE, EPSS, CISA KEV, SSVC |
| `get_advisories` | Microsoft, Red Hat, Ubuntu, plus advisory links |
| `find_exploits` | Exploit-DB, Nuclei, GitHub: metadata and links only, never code |
| `search_community` | Hacker News, Bluesky, Mastodon, X, Reddit, RSS feeds |

See a [real example report](docs/test-report-CVE-2021-44228.md) (German).

### How to read the evidence

Every statement cites IDs. `S1` is an external source, `E1` your own statement and appears only in the local report.

| Level | Meaning |
|---|---|
| A | Vendor or authority. CVE.org records count as A, even if a third party wrote them |
| B | Known security firm or researcher |
| C | Community. Statements that rest only on C are marked as unconfirmed |

`url` is the address the server really fetched, often a JSON API. `item_url` is the page of a single entry, for example a post. If a source returns only an ID, the server builds this link from it and sets `item_url_derived`.

## Your environment: stays on your computer

The language models behind Copilot and Claude Code run in the cloud, mostly at US providers. Even the sentence "you are affected" would tell them something about you. That is why two separate programs do the work:

```mermaid
flowchart LR
  P[Public sources<br>NVD, CISA, vendors ...]
  subgraph cloud [Cloud]
    M[Language model]
  end
  subgraph pc [Your computer]
    S[threat-intel-mcp<br>no access to your environment]
    L[threat-intel-local<br>no language model]
    E[(environment.yaml)]
    T[Your terminal<br>or a local file]
  end
  P -->|public data| S -->|general evidence| M
  P -->|public data| L
  E --> L --> T
```

Requests to the public sources contain the CVE ID and nothing about your environment.

| | `threat-intel-mcp` | `threat-intel-local` |
|---|---|---|
| Question | How does the CVE work, how urgent is it? | Does it affect **me**, and by when must I act? |
| Started by | Copilot or Claude Code | You, in your own terminal |
| Sees your environment | No. The code for it is not even loaded | Yes |
| Uses a language model | Yes, the one in your client | No. Fixed rules compare the data |

### Set up and use

1. Create the folder `.threat-intel` in your home directory and copy `environment.example.yaml` into it as `environment.yaml`. For another place, set `THREAT_INTEL_ENV_FILE`.
2. Enter your products, controls, detection tools and patch deadlines. Every field is optional. Put versions in quotes, because YAML turns `2.10` into `2.1`.
3. Open a terminal **outside your editor**, go to the folder of this project and run:

```
uv run --frozen --no-dev threat-intel-local CVE-2021-44228
```

Several CVE IDs are possible. `--lang en` or `--lang de` sets the language, `--output FILE` writes to a local file. The report shows affected products with the reason, your deadline, matching controls, gaps and vendor workarounds, each with evidence IDs.

| Result | Meaning |
|---|---|
| Affected according to your data | Product and version are in an affected range |
| Possibly affected | For example, the version is missing, the name is only similar, or a distribution package may contain a backported fix |
| No match in the maintained data | **Not** the same as "not affected": your list may be incomplete or use another name |

### What protects the data

- **Separation:** The MCP server has no tool, no input and no setting for the environment. Nothing can be switched on by mistake.
- **Order:** The local program downloads the public data first, closes all connections and only then reads your file.
- **Places:** It refuses files in project folders, which AI assistants can read, and in known sync folders such as OneDrive, Dropbox or iCloud.
- **Terminals:** It refuses to run inside Claude Code and the VS Code terminal.

### What it cannot protect

- **An AI assistant with access to your files.** An agent that runs under your user account can technically open every file you can open. The checks above prevent accidents, not intent. You can add block rules, but [Claude Code](https://code.claude.com/docs/en/permissions) and [Copilot](https://docs.github.com/en/copilot/concepts/context/content-exclusion) both describe theirs as no security boundary. **For a hard boundary, run `threat-intel-local` under a separate user account or on a computer without AI assistants**, and allow only that account to read the file.
- **What you type or paste.** Do not copy the local report into an AI chat.
- **The CVE ID itself.** The sources and, in the chat, the model see which CVEs you ask about. If you only look up CVEs that affect you, this gives hints. Looking up others as well makes them weaker.
- **Backups and unknown sync tools.** Check whether they copy the folder.

A block rule for Claude Code in `~/.claude/settings.json`, as an additional layer (written according to the documentation, not tested here):

```json
{ "permissions": { "deny": ["Read(~/.threat-intel/**)", "Bash(threat-intel-local *)", "Bash(uv run *threat-intel-local *)"] } }
```

### Why not another way

| Option | Data stays on the computer? | Assessment |
|---|---|---|
| **Fixed rules, no model (built)** | Yes | Traceable, no extra hardware. Writes no free text |
| Local language model | Yes, if set up correctly | Possible later addition, **not built**. Needs strong hardware and makes mistakes. "Local" is not enough as proof: [Ollama](https://docs.ollama.com/cloud) also offers cloud models through its local interface. `OLLAMA_NO_CLOUD=1` [turns them off](https://docs.ollama.com/faq) |
| Model in a European cloud | No | Different law, but the data still leaves the computer |
| Send pseudonyms to the cloud | No | Product, version and exposure are exactly the sensitive part |

## Operating costs

As of 26 December 2026. Prices change, so check the linked pages. Lines marked "assumption" are examples, so replace them with your own numbers.

| Item | Cost | Basis |
|---|---|---|
| This software, public sources | 0 | Open source, sources used without a paid key |
| Local report | 0 extra | Runs on your existing PC, about 1 second per CVE in the test |
| General analysis in the chat | about USD 0.32 to 0.49 each | Measured: 4 analyses of CVE-2021-44228 in Claude Code with Claude Opus 5.5, at API prices. Often covered by a subscription |
| GitHub Copilot Business | USD 19 per user and month | [GitHub](https://docs.github.com/en/copilot/concepts/billing-and-usage/organizations-and-enterprises/seats-and-billing-cycles), includes 1,900 AI credits |
| X as a source (off by default) | USD 0.05 per query with 10 posts | [X](https://docs.x.com/x-api/getting-started/pricing), USD 0.005 per post |
| Maintaining the environment file | EUR 840 in the first year | Assumption: 2 hours of setup plus 1 hour per month, EUR 60 per hour |

**The largest item is working time, not technology.** An outdated file gives wrong results, so plan the maintenance.

Only if you add a local language model later:

| Item | Cost | Basis |
|---|---|---|
| Graphics card with 16 GB | about USD 800 | [Price tracker](https://gpustories.com/prices/rtx-5060-ti-16gb/), strongly fluctuating |
| Electricity per analysis | about 1 cent | Assumption: 300 W for 5 minutes at 37.3 ct/kWh |
| Server running all year | about EUR 78 to 163 per year | Assumption: 50 W on average, at 17.9 ct (small and medium industry) or 37.3 ct (households), [BDEW](https://www.bdew.de/service/daten-und-grafiken/bdew-strompreisanalyse/), Germany |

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
- **Small attack surface:** Tools accept only a CVE ID and a number of days. Manipulated text cannot use them to send data out.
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
