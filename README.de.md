# threat-intel-mcp

[English](README.md)

Ein MCP-Server für Security-Analysten. Du gibst eine CVE ein und bekommst eine belegte Analyse: wie sie ausgenutzt wird, was ein Angreifer dafür braucht, welche Compensating Controls es gibt, und ob sie aktiv ausgenutzt wird. Ein eigenes Programm zeigt, was sie für deine Umgebung bedeutet, ohne dass diese Daten je an ein Sprachmodell gehen.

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

Für deine eigene Umgebung nutzt du statt des Chats [`threat-intel-local`](#deine-umgebung-bleibt-auf-deinem-rechner).

Der Prompt `analyze_cve` liefert ein festes Format mit sieben Abschnitten. In Claude Code:

```
/mcp__threat-intel__analyze_cve CVE-2021-44228 German
```

Die Argumente sind die CVE und die Sprache (optional).

| Tool | Zweck |
|---|---|
| `research_cve` | Alles in einem Aufruf |
| `get_cve_facts` | NVD, CVE.org, CVSS, CWE, EPSS, CISA KEV, SSVC |
| `get_advisories` | Microsoft, Red Hat, Ubuntu, dazu Links zu Advisories |
| `find_exploits` | Exploit-DB, Nuclei, GitHub: nur Metadaten und Links, nie Code |
| `search_community` | Hacker News, Bluesky, Mastodon, X, Reddit, RSS-Feeds |

So sieht ein [echter Beispielbericht](docs/test-report-CVE-2021-44228.md) aus.

### Belege lesen

Jede Aussage nennt IDs. `S1` ist eine externe Quelle, `E1` eine eigene Angabe von dir und kommt nur im lokalen Bericht vor.

| Stufe | Bedeutung |
|---|---|
| A | Hersteller oder Behörde. Einträge von CVE.org gelten als A, auch wenn ein Dritter sie geschrieben hat |
| B | Bekannte Security-Firma oder Forscher |
| C | Community. Aussagen, die nur auf C beruhen, sind als unbestätigt markiert |

`url` ist die Adresse, die der Server wirklich abgerufen hat, oft eine JSON-API. `item_url` ist die Seite eines einzelnen Eintrags, etwa eines Posts. Liefert eine Quelle nur eine ID, baut der Server den Link daraus und setzt `item_url_derived`.

## Deine Umgebung: bleibt auf deinem Rechner

Die Sprachmodelle hinter Copilot und Claude Code laufen in der Cloud, überwiegend bei US-Anbietern. Schon der Satz „du bist betroffen“ würde ihnen etwas über dich verraten. Deshalb teilen sich zwei getrennte Programme die Arbeit:

```mermaid
flowchart LR
  P[Öffentliche Quellen<br>NVD, CISA, Hersteller ...]
  subgraph cloud [Cloud]
    M[Sprachmodell]
  end
  subgraph pc [Dein Rechner]
    S[threat-intel-mcp<br>kein Zugriff auf deine Umgebung]
    L[threat-intel-local<br>kein Sprachmodell]
    E[(environment.yaml)]
    T[Dein Terminal<br>oder eine lokale Datei]
  end
  P -->|öffentliche Daten| S -->|allgemeine Belege| M
  P -->|öffentliche Daten| L
  E --> L --> T
```

Anfragen an die öffentlichen Quellen enthalten die CVE-ID und nichts über deine Umgebung.

| | `threat-intel-mcp` | `threat-intel-local` |
|---|---|---|
| Frage | Wie funktioniert die CVE, wie dringend ist sie? | Betrifft sie **mich**, und bis wann muss ich handeln? |
| Gestartet von | Copilot oder Claude Code | Dir, in deinem eigenen Terminal |
| Sieht deine Umgebung | Nein. Der Code dafür wird gar nicht erst geladen | Ja |
| Nutzt ein Sprachmodell | Ja, das in deinem Client | Nein. Feste Regeln gleichen die Daten ab |

### Einrichten und nutzen

1. Lege in deinem Benutzerordner den Ordner `.threat-intel` an und kopiere `environment.example.yaml` als `environment.yaml` hinein. Für einen anderen Ort setzt du `THREAT_INTEL_ENV_FILE`.
2. Trage Produkte, Schutzmaßnahmen, Erkennungswerkzeuge und Patch-Fristen ein. Alle Felder sind optional. Versionen gehören in Anführungszeichen, weil YAML aus `2.10` sonst `2.1` macht.
3. Öffne ein Terminal **außerhalb deines Editors**, wechsle in den Ordner dieses Projekts und führe aus:

```
uv run --frozen --no-dev threat-intel-local CVE-2021-44228
```

Mehrere CVE-IDs sind möglich. `--lang de` oder `--lang en` setzt die Sprache, `--output DATEI` schreibt in eine lokale Datei. Der Bericht zeigt betroffene Produkte mit Grund, deine Frist, passende Schutzmaßnahmen, Lücken und Workarounds der Hersteller, jeweils mit Beleg-IDs.

| Ergebnis | Bedeutung |
|---|---|
| Betroffen laut Angaben | Produkt und Version liegen in einem betroffenen Bereich |
| Möglicherweise betroffen | Zum Beispiel fehlt die Version, der Name ist nur ähnlich, oder ein Distributionspaket könnte den Fix schon enthalten |
| Kein Treffer in den gepflegten Daten | Heißt **nicht** „nicht betroffen“: Deine Liste kann unvollständig sein oder einen anderen Namen nutzen |

### Was die Daten schützt

- **Trennung:** Der MCP-Server hat kein Tool, keine Eingabe und keine Einstellung für die Umgebung. Nichts lässt sich versehentlich einschalten.
- **Reihenfolge:** Das lokale Programm lädt zuerst die öffentlichen Daten, schließt alle Verbindungen und liest erst dann deine Datei.
- **Orte:** Es verweigert Dateien in Projektordnern, die KI-Assistenten lesen können, und in bekannten Sync-Ordnern wie OneDrive, Dropbox oder iCloud.
- **Terminals:** Es verweigert den Start in Claude Code und im Terminal von VS Code.

### Was sich so nicht schützen lässt

- **Ein KI-Assistent mit Zugriff auf deine Dateien.** Ein Agent unter deinem Benutzerkonto kann technisch jede Datei öffnen, die du öffnen kannst. Die Prüfungen oben verhindern Versehen, keine Absicht. Du kannst zusätzlich Sperrregeln setzen, aber [Claude Code](https://code.claude.com/docs/en/permissions) und [Copilot](https://docs.github.com/en/copilot/concepts/context/content-exclusion) beschreiben ihre Regeln selbst als keine Sicherheitsgrenze. **Für eine harte Grenze führst du `threat-intel-local` unter einem eigenen Benutzerkonto oder auf einem Rechner ohne KI-Assistenten aus** und erlaubst nur diesem Konto, die Datei zu lesen.
- **Was du selbst eintippst oder einfügst.** Kopiere den lokalen Bericht nicht in einen KI-Chat.
- **Die CVE-ID selbst.** Die Quellen und im Chat auch das Modell sehen, nach welchen CVEs du fragst. Schlägst du nur CVEs nach, die dich betreffen, gibt das Hinweise. Schlägst du auch andere nach, werden sie schwächer.
- **Backups und unbekannte Sync-Programme.** Prüfe, ob sie den Ordner kopieren.

Eine Sperrregel für Claude Code in `~/.claude/settings.json` als zusätzliche Schicht (nach der Dokumentation geschrieben, hier nicht getestet):

```json
{ "permissions": { "deny": ["Read(~/.threat-intel/**)", "Bash(threat-intel-local *)", "Bash(uv run *threat-intel-local *)"] } }
```

### Warum nicht anders

| Möglichkeit | Daten bleiben auf dem Rechner? | Einschätzung |
|---|---|---|
| **Feste Regeln ohne Modell (gebaut)** | Ja | Nachvollziehbar, keine zusätzliche Hardware. Schreibt keinen freien Text |
| Lokales Sprachmodell | Ja, wenn richtig eingerichtet | Spätere Ergänzung möglich, **nicht gebaut**. Braucht starke Hardware und macht Fehler. „Lokal“ allein beweist nichts: [Ollama](https://docs.ollama.com/cloud) bietet über seine lokale Schnittstelle auch Cloud-Modelle an. `OLLAMA_NO_CLOUD=1` [schaltet sie ab](https://docs.ollama.com/faq) |
| Modell in einer europäischen Cloud | Nein | Anderes Recht, aber die Daten verlassen den Rechner trotzdem |
| Pseudonyme an die Cloud schicken | Nein | Produkt, Version und Exposition sind gerade der sensible Teil |

## Betriebskosten

Stand 26. Dezember 2026. Preise ändern sich, prüfe die verlinkten Seiten. Mit „Annahme“ markierte Zeilen sind Beispiele, setze dort deine eigenen Zahlen ein.

| Posten | Kosten | Grundlage |
|---|---|---|
| Diese Software, öffentliche Quellen | 0 | Open Source, Quellen ohne bezahlten Key genutzt |
| Lokaler Bericht | 0 zusätzlich | Läuft auf deinem vorhandenen PC, im Test rund 1 Sekunde pro CVE |
| Allgemeine Analyse im Chat | etwa 0,32 bis 0,49 US-Dollar pro Stück | Gemessen: 4 Analysen von CVE-2021-44228 in Claude Code mit Claude Opus 5.5, zu API-Preisen. Oft durch ein Abo abgedeckt |
| GitHub Copilot Business | 19 US-Dollar pro Nutzer und Monat | [GitHub](https://docs.github.com/en/copilot/concepts/billing-and-usage/organizations-and-enterprises/seats-and-billing-cycles), enthält 1.900 AI Credits |
| X als Quelle (standardmäßig aus) | 0,05 US-Dollar pro Abfrage mit 10 Posts | [X](https://docs.x.com/x-api/getting-started/pricing), 0,005 US-Dollar pro Post |
| Pflege der Umgebungsdatei | 840 Euro im ersten Jahr | Annahme: 2 Stunden Einrichtung plus 1 Stunde pro Monat, 60 Euro pro Stunde |

**Der größte Posten ist Arbeitszeit, nicht Technik.** Eine veraltete Datei liefert falsche Ergebnisse, plane die Pflege also ein.

Nur falls du später ein lokales Sprachmodell ergänzt:

| Posten | Kosten | Grundlage |
|---|---|---|
| Grafikkarte mit 16 GB | etwa 800 US-Dollar | [Preistracker](https://gpustories.com/prices/rtx-5060-ti-16gb/), stark schwankend |
| Strom pro Analyse | etwa 1 Cent | Annahme: 300 W für 5 Minuten bei 37,3 ct/kWh |
| Server im Dauerbetrieb | etwa 78 bis 163 Euro pro Jahr | Annahme: im Schnitt 50 W, bei 17,9 ct (kleine und mittlere Industrie) oder 37,3 ct (Haushalte), [BDEW](https://www.bdew.de/service/daten-und-grafiken/bdew-strompreisanalyse/) |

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
- **Kleine Angriffsfläche:** Die Tools nehmen nur eine CVE-ID und eine Anzahl Tage an. Manipulierter Text kann über sie keine Daten nach außen schicken.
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
