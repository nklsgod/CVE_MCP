# threat-intel-mcp

[English](README.md)

Ein MCP-Server für Security-Analysten. Du gibst eine CVE ein und bekommst eine belegte Analyse: wie sie ausgenutzt wird, was ein Angreifer dafür braucht, welche Compensating Controls es gibt, ob sie aktiv ausgenutzt wird und auf Wunsch, was sie für deine Umgebung bedeutet.

Der Server sammelt nur Belege. Die Analyse schreibt das Sprachmodell in deinem Client (GitHub Copilot oder Claude Code). Alle Tools lesen nur. Der Server läuft über stdio, öffnet keinen Port und ruft selbst kein Sprachmodell auf.

## Einrichten

Du brauchst [uv](https://docs.astral.sh/uv/getting-started/installation/). Es installiert auch ein passendes Python (ab 3.11).

| System | uv installieren |
|---|---|
| Windows (PowerShell) | `winget install --id=astral-sh.uv -e` |
| macOS | `brew install uv` |
| Linux | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |

Danach auf jedem System:

```
git clone <URL dieses Repositorys>
cd <Ordner>
uv sync --no-dev
```

Mehr ist nicht nötig, weder ein Key noch eine weitere Datei. Ohne uv: `python -m venv .venv`, aktivieren, `pip install .` ausführen und in der Client-Konfiguration `threat-intel-mcp` als Befehl eintragen. Indirekte Abhängigkeiten sind dann nicht gepinnt.

### Claude Code

Starte `claude` im Projektordner und erlaube den Server aus `.mcp.json`. `/mcp` zeigt den Status. So nutzt du ihn in allen Projekten:

```
claude mcp add --scope user threat-intel -- uv run --frozen --no-dev --directory /pfad/zum/ordner threat-intel-mcp
```

### GitHub Copilot in VS Code

Öffne den Projektordner in VS Code, vertraue ihm und nutze den Chat im Agent Mode. **MCP: List Servers** zeigt den Server.

Es liegen zwei Dateien bei, weil VS Code sein Format umstellt ([Dokumentation](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration)):

- `.mcp.json` liest der aktuelle Copilot-Harness. Claude Code nutzt dieselbe Datei.
- `.vscode/mcp.json` ist für den älteren „Local“-Harness, den VS Code im Februar 2027 entfernt. Erscheint der Server doppelt, schalte einen Eintrag ab.

Läuft VS Code unter Windows und das Projekt in WSL, nutze für beides dieselbe Seite. Eine `.venv` von der einen Seite funktioniert auf der anderen nicht.

In Firmen muss eventuell ein Administrator MCP-Server für Copilot erlauben.

## Nutzen

Beispielfragen:

- „Analysiere CVE-2021-44228.“
- „Welche Workarounds nennt der Hersteller für CVE-2020-1350?“
- „Gibt es öffentliche Exploits für CVE-2024-3094?“
- „Was bedeutet CVE-2021-44228 für meine Umgebung?“

Der Prompt `analyze_cve` liefert ein festes Format mit acht Abschnitten. In Claude Code:

```
/mcp__threat-intel__analyze_cve CVE-2021-44228 true German
```

Die Argumente sind die CVE, ob deine Umgebung einbezogen wird (optional) und die Sprache (optional).

| Tool | Zweck |
|---|---|
| `research_cve` | Alles in einem Aufruf, auf Wunsch mit deiner Umgebung |
| `get_cve_facts` | NVD, CVE.org, CVSS, CWE, EPSS, CISA KEV, SSVC |
| `get_advisories` | Microsoft, Red Hat, Ubuntu, dazu Links zu Advisories |
| `find_exploits` | Exploit-DB, Nuclei, GitHub: nur Metadaten und Links, nie Code |
| `search_community` | Hacker News, Bluesky, Mastodon, X, Reddit, RSS-Feeds |
| `match_environment` | Gleicht eine CVE mit deiner Umgebungsdatei ab |

So sieht ein [echter Beispielbericht](docs/test-report-CVE-2021-44228.md) aus.

### Belege lesen

Jede Aussage nennt IDs. `S1` ist eine externe Quelle, `E1` eine eigene Angabe von dir.

| Stufe | Bedeutung |
|---|---|
| A | Hersteller oder Behörde. Einträge von CVE.org gelten als A, auch wenn ein Dritter sie geschrieben hat |
| B | Bekannte Security-Firma oder Forscher |
| C | Community. Aussagen, die nur auf C beruhen, sind als unbestätigt markiert |

`url` ist die Adresse, die der Server wirklich abgerufen hat, oft eine JSON-API. `item_url` ist die Seite eines einzelnen Eintrags, etwa eines Posts. Liefert eine Quelle nur eine ID, baut der Server den Link daraus und setzt `item_url_derived`.

## Deine Umgebung (optional)

1. Kopiere `environment.example.yaml` im Projektordner nach `environment.yaml`. Git ignoriert diese Datei. Für einen anderen Ort setzt du `THREAT_INTEL_ENV_FILE`.
2. Trage Produkte, Schutzmaßnahmen, Erkennungswerkzeuge und Patch-Fristen ein. Alle Felder sind optional. Versionen gehören in Anführungszeichen, weil YAML aus `2.10` sonst `2.1` macht.
3. Änderungen wirken ohne Neustart. Fehler werden mit Feldname gemeldet.

| Ergebnis | Bedeutung |
|---|---|
| Betroffen laut Angaben | Produkt und Version liegen in einem betroffenen Bereich |
| Möglicherweise betroffen | Zum Beispiel fehlt die Version, der Name ist nur ähnlich, oder ein Distributionspaket könnte den Fix schon enthalten |
| Kein Treffer in den gepflegten Daten | Heißt **nicht** „nicht betroffen“: Deine Liste kann unvollständig sein oder einen anderen Namen nutzen |

> **Datenschutz:** Der Abgleich läuft auf deinem Rechner. Nichts aus dieser Datei geht an Quellen, Suchmaschinen, Logs oder den Cache. Die relevanten Einträge gehen aber **an das Sprachmodell deines Clients** und damit an dessen Anbieter. Trage keine Hostnamen, IP-Adressen, Personen oder Zugangsdaten ein. Der Server entfernt erkennbare IP-Adressen, E-Mail-Adressen und Passwörter aus der Antwort, aber das ist nur ein Sicherheitsnetz.

## Keys (optional)

Setze Keys als Umgebungsvariablen deines Betriebssystems und starte den Client neu. Der Server liest `.env` nicht selbst. Alle Namen stehen in `.env.example`. Schreibe Keys nie in `.mcp.json` oder `.vscode/mcp.json`.

| Variable | Zweck |
|---|---|
| `NVD_API_KEY` | 50 statt 5 NVD-Abfragen pro 30 Sekunden |
| `THREAT_INTEL_GITHUB_TOKEN` | Höheres Suchlimit. Ein Token ohne jede Berechtigung reicht |
| `MASTODON_TOKEN` | Mastodon-Suche, Scope `read:search` |
| `X_BEARER_TOKEN` | X-Suche. Braucht zusätzlich `x: true` in der Konfiguration |
| `REDDIT_CLIENT_ID`, `REDDIT_CLIENT_SECRET` | Reddit-Suche. Braucht zusätzlich `reddit: true` und eine von Reddit freigegebene App |

Eine Quelle ohne ihren Key wird übersprungen und als nicht abgefragt gemeldet.

**X kostet Geld:** [0,005 US-Dollar pro gelesenem Post](https://docs.x.com/x-api/getting-started/pricing), Stand Dezember 2026. Der Server liest 10 Posts pro Abfrage, höchstens 20, und behält das Ergebnis 12 Stunden im Cache, solange er läuft.

Um Quellen oder Feeds an- und abzuschalten, kopiere `config.example.yaml` nach `config.yaml`, setze `THREAT_INTEL_CONFIG_FILE` auf den Pfad und starte den Server neu.

## Sicherheit

- **Ausgehende Anfragen:** Nur HTTPS auf Port 443. Der Server löst Namen selbst auf, blockiert private Adressen und verbindet sich genau mit der geprüften Adresse, auch nach Redirects. Größe, Zeit und Anzahl der Anfragen sind begrenzt.
- **Kleine Angriffsfläche:** Die Tools nehmen nur eine CVE-ID, eine Anzahl Tage und einen Ja/Nein-Schalter an. Manipulierter Text kann über sie keine Daten nach außen schicken.
- **Abgerufene Texte sind nicht vertrauenswürdig:** Sie sind als Daten gekennzeichnet, bereinigt und gekürzt. **Das senkt das Risiko durch Prompt Injection, schließt sie aber nicht aus.** Sei vorsichtig, wenn andere Tools im selben Chat Daten senden oder etwas ändern können, und lass deren Rückfragen eingeschaltet.
- **Keys** gehen nur an den jeweiligen Dienst und nie in Logs oder Antworten.

## Grenzen

- Die Analyse schreibt ein Sprachmodell. Prüfe wichtige Aussagen an den verlinkten Belegen.
- Erkennungsregeln sind ungetestete Vorschläge.
- Fehlende Treffer beweisen nichts. Feeds enthalten nur die neuesten Beiträge eines Blogs, X nur die letzten 7 Tage.
- Herstellertexte kommen nur von Microsoft, Red Hat und Ubuntu. Für andere bekommst du Links.
- HTTP-Proxys werden noch nicht unterstützt.
- Die Microsoft-Schnittstelle ist die hinter dem Security Update Guide. Sie funktioniert ohne Login, Microsoft kann sie aber ohne Ankündigung ändern.
- Beachte die Bedingungen jeder Quelle. Vor allem Reddit schränkt die kommerzielle Nutzung ein.

## Entwicklung

```
uv sync
uv run pytest
```

Die Tests nutzen gemockte Antworten und brauchen kein Netz. Jede Quelle ist ein Modul in `src/threat_intel_mcp/sources/`.

Lizenz: [Apache-2.0](LICENSE)
