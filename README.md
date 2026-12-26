# threat-intel-mcp

Read-only MCP server (stdio) that collects cited evidence about CVEs. The language model in your client writes the analysis.

> Work in progress. Available so far: `get_cve_facts` (NVD, CVE.org, EPSS, CISA KEV). Client setup and a full guide in German and English follow.

## Development

Requires Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run pytest
uv run threat-intel-mcp
```

`NVD_API_KEY` is optional and raises the NVD rate limit.

License: Apache-2.0
