# SOC Tier 1 Analyst MVP

Eine lokale SOC-Triage-Workbench, gebaut als Vibe-Coding-Projekt: Alerts rein, Senior-Tier-1-Denken raus.

Das Tool ist bewusst klein, schnell startbar und erklärbar. Es soll Analysten beim Üben helfen und als Fundament für ein späteres Profi-SOC-Tool dienen.

## Features

- Alert-Ingest per Freitext oder Sample-Cases
- lokale Case-Speicherung im Browser
- Case-Status: `New`, `In Triage`, `Escalated`, `Closed`
- Risk Score, Confidence, Severity und Verdict
- MITRE-ATT&CK-nahe Zuordnung
- Indicator Extraction für IPs, URLs, Hosts, Hashes und User
- Alarmstufe-Rot-Erkennung für Ransomware, Domain-Admin-Missbrauch, Credential Dumping, C2 Beaconing und Data Exfiltration
- Missing-Evidence-Hinweise wie ein erfahrener Tier-1-Analyst
- False-Positive-Checks
- Senior Checklist zum Abhaken
- Analyst Decision und exportierbare Case Note

## Start

```powershell
npm start
```

Oder ohne npm:

```powershell
node .\server.mjs
```

Dann öffnen:

```text
http://127.0.0.1:4173
```

Alternativ kann `index.html` direkt im Browser geöffnet werden.

## Projektstruktur

```text
index.html    UI-Struktur
styles.css    Dark SOC Workbench Styling
app.js        Triage Engine, Cases, Playbooks, lokale Persistenz
server.mjs    kleiner lokaler Static Server ohne Dependencies
```

## Wichtiger Hinweis

Dieses Projekt ist ein Lern- und Prototyping-Tool. Es ersetzt kein SIEM, kein EDR, kein SOAR und keine Incident-Response-Prozesse. Riskante Actions wie Host-Isolation, Account-Deaktivierung oder Token-Revocation sollten in echten Umgebungen immer über definierte Approval-Prozesse laufen.

## Roadmap

- JSON/CSV Import für echte Alert-Exports
- Case Export als Markdown oder JSON
- Connector-Framework für SIEM, EDR und Identity Provider
- Backend mit Datenbank und Multi-User-Support
- echte MITRE ATT&CK Mapping-Tabelle
- Analystenfeedback für bessere False-Positive-Erkennung

## Vibe

Gebaut aus der Idee: Was wäre, wenn eine kleine lokale App denkt wie ein SOC Analyst Tier 1 mit sehr viel Erfahrung?
