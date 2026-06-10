const STORAGE_KEY = "soc-tier1-pro-cases-v1";

const state = {
  alerts: [],
  activeId: null,
  tab: "summary",
};

const sampleAlerts = [
  {
    id: crypto.randomUUID(),
    title: "Mass file encryption detected on file server",
    source: "EDR",
    entity: "SRV-FILE-003",
    raw: "EDR detected rapid file modifications and rename operations on shared drive. More than 18000 files modified within 12 minutes. Files renamed with extension .locked. Process C:\\Users\\svc-backup\\AppData\\Roaming\\svhost.exe. Parent process powershell.exe -enc SQBFAFg. Several ransom note files created RECOVER_FILES.txt. Host is central file server for accounting and operations.",
    createdAt: new Date(Date.now() - 1000 * 60 * 9).toISOString(),
    status: "New",
    analystVerdict: "",
    checkedSteps: [],
  },
  {
    id: crypto.randomUUID(),
    title: "Domain admin login from unknown workstation",
    source: "Identity",
    entity: "corp\\adm.krueger",
    raw: "Successful interactive login using domain admin account corp\\adm.krueger. Source host WIN-TMP-447 is not managed in CMDB. Login occurred outside admin maintenance window. User normally logs in only from PAW-ADM-002. MFA was not required for this legacy authentication flow. Shortly after login, account accessed DC-01 and DC-02. Multiple directory replication permission checks observed.",
    createdAt: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
    status: "New",
    analystVerdict: "",
    checkedSteps: [],
  },
  {
    id: crypto.randomUUID(),
    title: "Office spawned encoded PowerShell",
    source: "EDR",
    entity: "WIN-FIN-042",
    raw: "winword.exe spawned powershell.exe -enc JABXAGM. Parent file Invoice_Overdue.docm opened from email attachment. PowerShell attempted connection to hxxp://185.199.110.153/a.dat. Defender blocked payload but process execution occurred. Host belongs to finance department. User has access to payment systems.",
    createdAt: new Date(Date.now() - 1000 * 60 * 51).toISOString(),
    status: "In Triage",
    analystVerdict: "",
    checkedSteps: [],
  },
  {
    id: crypto.randomUUID(),
    title: "Port scan from internal scanner",
    source: "Firewall",
    entity: "10.10.4.20",
    raw: "Nmap-like connection pattern from vulnerability-scanner-01 against server subnet. Change ticket CHG-2921 active. Source asset tagged security_scanner. No auth failures, no payload delivery.",
    createdAt: new Date(Date.now() - 1000 * 60 * 7).toISOString(),
    status: "New",
    analystVerdict: "",
    checkedSteps: [],
  },
];

const rules = [
  {
    id: "active-ransomware",
    label: "Aktive Ransomware- oder Mass Encryption-Indikatoren",
    score: 42,
    tactic: "Impact",
    technique: "T1486 Data Encrypted for Impact",
    severityFloor: "critical",
    tests: ["mass file encryption", ".locked", "ransom note", "recover_files", "rapid file modifications", "files renamed"],
    playbook: ["IR sofort informieren", "Host-Isolation nach Freigabe/Prozess anstoßen", "Betroffene Shares und Write-Account identifizieren", "Backup-/Snapshot-Team alarmieren", "Patient Zero und erste Schreiboperation suchen"],
  },
  {
    id: "domain-admin",
    label: "Privileged Account Abuse / Domain Admin Risiko",
    score: 36,
    tactic: "Privilege Escalation",
    technique: "T1078.002 Domain Accounts",
    severityFloor: "critical",
    tests: ["domain admin", "dc-01", "dc-02", "directory replication", "legacy authentication", "not managed in cmdb", "outside admin maintenance window"],
    playbook: ["Admin-Login-Pfad und Source Host validieren", "PAW-/Jump-Host-Abweichung dokumentieren", "DC-Zugriffe im Zeitfenster prüfen", "Change-/Wartungsfenster verifizieren", "Tier 2 mit Account, Host und DC-Timeline eskalieren"],
  },
  {
    id: "credential-dumping",
    label: "Credential Dumping Verhalten",
    score: 38,
    tactic: "Credential Access",
    technique: "T1003 OS Credential Dumping",
    severityFloor: "critical",
    tests: ["lsass", "procdump", "sekurlsa", "credential dumping", "lsass.dmp", "dump creation"],
    playbook: ["Prozessbaum sichern", "Dump-Datei-Pfad und Hash dokumentieren", "Account-Exposure bewerten", "Outbound-Verbindungen danach prüfen", "Credential-Rotation mit IR abstimmen"],
  },
  {
    id: "c2-beacon",
    label: "C2 Beaconing oder bekannte Malware-Infrastruktur",
    score: 34,
    tactic: "Command and Control",
    technique: "T1071 Application Layer Protocol",
    severityFloor: "critical",
    tests: ["beacon", "c2", "cobalt strike", "every 60 seconds", "command and control", "threat intel marks"],
    playbook: ["Beacon-Zeitmuster bestätigen", "Domain/IP Reputation dokumentieren", "Prozess und Datei-Hash erfassen", "EDR-Isolation vorbereiten", "Scope nach gleichen IOCs suchen"],
  },
  {
    id: "data-exfiltration",
    label: "Möglicher Datenabfluss",
    score: 34,
    tactic: "Exfiltration",
    technique: "T1041 Exfiltration Over C2 Channel",
    severityFloor: "critical",
    tests: ["exfiltration", "uploaded", "gb", "downloaded", "sharepoint", "unknown external", "customer", "payroll", "contracts"],
    playbook: ["Datenumfang und betroffene Ordner sichern", "Login-Kontext vor dem Download prüfen", "Ziel-IP/ASN bewerten", "Manager- oder Business-Bestätigung dokumentieren", "IR/Datenschutz nach Prozess informieren"],
  },
  {
    id: "impossible-travel",
    label: "Impossible travel / atypischer Login",
    score: 24,
    tactic: "Initial Access",
    technique: "T1078 Valid Accounts",
    tests: ["impossible travel", "new device", "atypical", "unusual country", "travel", "geo"],
    playbook: ["Login-Orte und Zeitabstand prüfen", "MFA-Details und Device Fingerprint bewerten", "User kontaktieren", "OAuth Grants und Mailbox-Regeln prüfen"],
  },
  {
    id: "password-spray",
    label: "Password Spray mit möglichem Treffer",
    score: 24,
    tactic: "Credential Access",
    technique: "T1110.003 Password Spraying",
    tests: ["password spray", "multiple unsuccessful", "failed attempts", "successful login observed", "mfa push"],
    playbook: ["Betroffene Accounts zählen", "Erfolgreiche Logins nach Failures suchen", "MFA-Methode prüfen", "Quell-IP und ASN bewerten", "Account-Risiko für Tier 2 zusammenfassen"],
  },
  {
    id: "powershell",
    label: "Encoded oder verdächtige PowerShell",
    score: 28,
    tactic: "Execution",
    technique: "T1059.001 PowerShell",
    tests: ["powershell", "-enc", "encoded", "spawned by winword", "download"],
    playbook: ["Prozessbaum aus EDR ziehen", "Commandline dekodieren", "Hash und URL gegen Threat Intel prüfen", "Host-Isolation vorbereiten"],
  },
  {
    id: "oauth",
    label: "Riskanter OAuth Consent",
    score: 22,
    tactic: "Credential Access",
    technique: "T1528 Steal Application Access Token",
    tests: ["oauth", "consent", "unknown app", "offline_access", "files.read.all", "mail.read"],
    playbook: ["App-Berechtigungen prüfen", "Consent widerrufen lassen", "Refresh Tokens invalidieren", "Tenant-weite App-Suche ausführen"],
  },
  {
    id: "critical-asset",
    label: "Kritisches Asset oder sensibler Datenkontext",
    score: 15,
    tactic: "Impact",
    technique: "Business Critical Asset",
    tests: ["finance", "payment", "payroll", "legal", "board", "privileged", "criticality", "high criticality", "server"],
    playbook: ["Asset-Kritikalität bestätigen", "Owner und Business-Service identifizieren", "Change-Fenster gegenprüfen"],
  },
  {
    id: "blocked",
    label: "Security Control hat Payload blockiert",
    score: -8,
    tactic: "Defense",
    technique: "Control Prevented",
    tests: ["blocked", "quarantined", "prevented"],
    playbook: ["Block-Status verifizieren", "Resteffekte prüfen", "Falls keine Ausführung: Monitoring statt Isolation"],
  },
  {
    id: "known-scanner",
    label: "Bekannter Scanner / autorisierte Wartung",
    score: -32,
    tactic: "Benign Activity",
    technique: "Authorized Scanning",
    tests: ["vulnerability-scanner", "security_scanner", "change ticket", "chg-", "nmap-like"],
    playbook: ["Change Ticket prüfen", "Scanner-Asset-Tag bestätigen", "Nur schließen, wenn Zielumfang passt"],
  },
];

const seniorQuestions = [
  { id: "scope", text: "Scope geprüft: Gibt es weitere Hosts, User oder gleiche IOCs im Zeitfenster?" },
  { id: "business", text: "Business-Kontext geprüft: Change, Admin-Task, Scanner oder legitime Wartung ausgeschlossen?" },
  { id: "impact", text: "Impact bewertet: Kritisches Asset, privilegierter User oder sensible Daten betroffen?" },
  { id: "timeline", text: "Timeline gebaut: Was passierte vor und nach dem Alert?" },
  { id: "containment", text: "Containment-Frage geklärt: Welche Aktion braucht menschliche Freigabe?" },
];

function normalize(text) {
  return text.toLowerCase();
}

function analyzeAlert(alert) {
  const text = normalize(`${alert.title} ${alert.source} ${alert.entity} ${alert.raw}`);
  const matches = rules
    .map((rule) => {
      const hits = rule.tests.filter((test) => text.includes(test));
      return hits.length ? { ...rule, hits } : null;
    })
    .filter(Boolean);

  const positiveScore = matches.reduce((sum, match) => sum + Math.max(match.score, 0), 0);
  const mitigation = matches.reduce((sum, match) => sum + Math.min(match.score, 0), 0);
  const sourceWeight = alert.source === "EDR" ? 8 : alert.source === "Identity" ? 7 : alert.source === "Cloud" ? 6 : 3;
  const rawLengthWeight = Math.min(Math.floor(alert.raw.length / 110), 9);
  const score = clamp(positiveScore + mitigation + sourceWeight + rawLengthWeight, 0, 100);
  const confidence = clamp(42 + matches.length * 9 + rawLengthWeight * 2, 35, 97);
  const severity = severityFromScore(score, matches);

  const verdict =
    severity === "critical" || score >= 65
      ? { label: "Escalate to Tier 2 / IR", className: "escalate" }
      : score >= 35
        ? { label: "Continue Triage", className: "monitor" }
        : { label: "Likely Benign / Close", className: "close" };

  const tactic = matches.find((match) => match.score > 0)?.tactic || "Benign Activity";
  const techniques = [...new Set(matches.map((match) => match.technique))];
  const playbook = [...new Set([...matches.flatMap((match) => match.playbook), ...seniorQuestions.map((item) => item.text)])];
  const entities = extractEntities(alert.raw);
  const redFlags = matches.filter((match) => match.score >= 30 || match.severityFloor === "critical");
  const falsePositiveChecks = buildFalsePositiveChecks(matches);
  const missingEvidence = buildMissingEvidence(matches, entities, alert);

  return {
    score,
    confidence,
    verdict,
    severity,
    tactic,
    techniques,
    matches,
    playbook,
    entities,
    redFlags,
    falsePositiveChecks,
    missingEvidence,
    timeline: buildTimeline(alert, matches),
  };
}

function severityFromScore(score, matches) {
  if (matches.some((match) => match.severityFloor === "critical")) return "critical";
  if (score >= 72) return "critical";
  if (score >= 55) return "high";
  if (score >= 28) return "medium";
  return "low";
}

function extractEntities(raw) {
  const ips = raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  const users = raw.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) || [];
  const hosts = raw.match(/\b(?:WIN|SRV|LAP|DESK|DC|PAW)-[A-Z0-9-]+\b/g) || [];
  const urls = raw.match(/hxxps?:\/\/[^\s]+|https?:\/\/[^\s]+/gi) || [];
  const hashes = raw.match(/\b[a-f0-9]{32,64}\b/gi) || [];
  return {
    ips: [...new Set(ips)],
    users: [...new Set(users)],
    hosts: [...new Set(hosts)],
    urls: [...new Set(urls)],
    hashes: [...new Set(hashes)],
  };
}

function buildFalsePositiveChecks(matches) {
  const checks = ["Change Ticket, Wartungsfenster oder genehmigte Admin-Aktion prüfen"];
  if (matches.some((match) => match.id === "known-scanner")) checks.push("Scanner-Asset-Tag, Zielnetz und Zeitfenster gegen Change Ticket abgleichen");
  if (matches.some((match) => match.id === "blocked")) checks.push("Verifizieren, ob der Block vor Ausführung passiert ist oder erst nach Prozessstart");
  if (matches.some((match) => match.id === "impossible-travel")) checks.push("VPN, Reise, Mobile Carrier, Proxy und Conditional-Access-Logs prüfen");
  if (matches.some((match) => match.id === "powershell")) checks.push("Admin-Skript, Softwareverteilung und signierte interne Quelle ausschließen");
  return [...new Set(checks)];
}

function buildMissingEvidence(matches, entities, alert) {
  const missing = [];
  if (!entities.ips.length) missing.push("Quell- und Ziel-IP fehlen oder wurden nicht extrahiert");
  if (!entities.hosts.length && alert.source !== "Identity") missing.push("Host- oder Endpoint-Name fehlt");
  if (matches.some((match) => ["powershell", "credential-dumping", "c2-beacon"].includes(match.id)) && !entities.hashes.length) {
    missing.push("Datei-Hash fehlt fuer Threat-Intel- und EDR-Suche");
  }
  if (matches.some((match) => ["impossible-travel", "password-spray", "domain-admin"].includes(match.id))) {
    missing.push("MFA-Details, Device Fingerprint und Login-Historie muessen bestaetigt werden");
  }
  if (matches.some((match) => match.id === "data-exfiltration")) missing.push("Betroffene Datenklassen und genehmigter Business-Grund muessen bestaetigt werden");
  return missing.length ? missing : ["Keine offensichtlichen Pflichtdaten fehlen. Analyst sollte trotzdem Scope und Business-Kontext pruefen."];
}

function buildTimeline(alert, matches) {
  const time = new Date(alert.createdAt).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" });
  return [
    { title: "Alert empfangen", body: `${alert.source} meldet ${alert.title} fuer ${alert.entity}.`, time },
    ...matches.slice(0, 6).map((match) => ({
      title: match.label,
      body: `Treffer: ${match.hits.join(", ")}. Mapping: ${match.technique}.`,
      time: "Triage",
    })),
  ];
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function saveState() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ alerts: state.alerts, activeId: state.activeId }));
}

function loadState() {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
    if (stored?.alerts?.length) {
      state.alerts = stored.alerts;
      state.activeId = stored.activeId || stored.alerts[0].id;
      return;
    }
  } catch {
    localStorage.removeItem(STORAGE_KEY);
  }
  state.alerts = sampleAlerts.map((alert) => ({ ...alert, id: crypto.randomUUID() }));
  state.activeId = state.alerts[0].id;
  saveState();
}

function render() {
  const enriched = state.alerts.map((alert) => ({ alert, analysis: analyzeAlert(alert) }));
  document.getElementById("queueCount").textContent = String(state.alerts.length);
  document.getElementById("criticalCount").textContent = String(enriched.filter((item) => item.analysis.severity === "critical").length);
  document.getElementById("slaCount").textContent = String(enriched.filter((item) => item.analysis.verdict.className === "escalate").length);

  const list = document.getElementById("alertList");
  list.innerHTML = "";

  if (!state.alerts.length) {
    list.innerHTML = '<p class="muted-empty">Keine Cases. Lade Samples oder fuege einen Alert ein.</p>';
  }

  enriched.forEach(({ alert, analysis }) => {
    const card = document.createElement("button");
    card.type = "button";
    card.className = `alert-card ${alert.id === state.activeId ? "active" : ""}`;
    card.innerHTML = `
      <span class="severity sev-${analysis.severity}">${analysis.severity.toUpperCase()}</span>
      <strong>${escapeHtml(alert.title)}</strong>
      <small>${escapeHtml(alert.status || "New")} · ${escapeHtml(alert.source)} · ${escapeHtml(alert.entity)}</small>
      <small>Risk ${analysis.score} · ${analysis.verdict.label}</small>
    `;
    card.addEventListener("click", () => {
      state.activeId = alert.id;
      saveState();
      render();
    });
    list.appendChild(card);
  });

  renderAnalysis(state.alerts.find((alert) => alert.id === state.activeId));
}

function renderAnalysis(alert) {
  const title = document.getElementById("caseTitle");
  const badge = document.getElementById("verdictBadge");
  const risk = document.getElementById("riskScore");
  const confidence = document.getElementById("confidenceScore");
  const mitre = document.getElementById("mitreTactic");

  if (!alert) {
    title.textContent = "Kein Alert ausgewaehlt";
    badge.textContent = "Wartet";
    badge.className = "verdict muted";
    risk.textContent = "--";
    confidence.textContent = "--";
    mitre.textContent = "--";
    ["summary", "evidence", "playbook", "decision", "case"].forEach((id) => {
      document.getElementById(id).innerHTML = '<div class="note-block">Waehle links einen Case aus oder fuege rechts einen neuen Alert hinzu.</div>';
    });
    return;
  }

  const analysis = analyzeAlert(alert);
  title.textContent = alert.title;
  badge.textContent = analysis.verdict.label;
  badge.className = `verdict ${analysis.verdict.className}`;
  risk.textContent = String(analysis.score);
  confidence.textContent = `${analysis.confidence}%`;
  mitre.textContent = analysis.tactic;

  document.getElementById("summary").innerHTML = renderSummary(alert, analysis);
  document.getElementById("evidence").innerHTML = renderEvidence(alert, analysis);
  document.getElementById("playbook").innerHTML = renderPlaybook(alert, analysis);
  document.getElementById("decision").innerHTML = renderDecision(alert, analysis);
  document.getElementById("case").innerHTML = renderCaseNote(alert, analysis);
}

function renderSummary(alert, analysis) {
  const topReasons = analysis.matches.length
    ? analysis.matches.map((match) => `<li>${escapeHtml(match.label)} <small>(${escapeHtml(match.technique)})</small></li>`).join("")
    : "<li>Keine starken Risikosignale erkannt.</li>";
  const redFlags = analysis.redFlags.length
    ? analysis.redFlags.map((flag) => `<li>${escapeHtml(flag.label)}: ${escapeHtml(flag.hits.join(", "))}</li>`).join("")
    : "<li>Keine Alarmstufe-Rot-Signale erkannt.</li>";

  return `
    <div class="insight-grid">
      <div class="insight">
        <h3>Senior Verdict</h3>
        <p>${escapeHtml(analysis.verdict.label)} mit Risiko ${analysis.score}/100 und ${analysis.confidence}% Confidence.</p>
      </div>
      <div class="insight">
        <h3>Case Status</h3>
        <div class="status-controls">
          ${["New", "In Triage", "Escalated", "Closed"].map((status) => `<button class="status-button ${alert.status === status ? "active" : ""}" data-status="${status}" type="button">${status}</button>`).join("")}
        </div>
      </div>
      <div class="insight">
        <h3>Warum</h3>
        <ul class="list">${topReasons}</ul>
      </div>
      <div class="insight">
        <h3>Alarmstufe Rot Checks</h3>
        <ul class="list">${redFlags}</ul>
      </div>
      <div class="insight">
        <h3>Fehlende Evidence</h3>
        <ul class="list">${analysis.missingEvidence.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>
      </div>
      <div class="insight">
        <h3>Senior Empfehlung</h3>
        <p>${seniorRecommendation(analysis)}</p>
      </div>
    </div>
  `;
}

function seniorRecommendation(analysis) {
  if (analysis.severity === "critical") {
    return "Nicht als normales Ticket behandeln. Sofort eskalieren, Evidence sichern, Scope starten und Containment nur nach Freigabe/Prozess ausloesen.";
  }
  if (analysis.score >= 55) return "Triage beschleunigen, fehlende Evidence gezielt einsammeln und Eskalation vorbereiten.";
  if (analysis.score >= 35) return "Noch nicht schliessen. Erst False-Positive-Pfad, Timeline und Scope sauber dokumentieren.";
  return "Kann geschlossen werden, wenn Business-Kontext und False-Positive-Kriterien belegt sind.";
}

function renderEvidence(alert, analysis) {
  const entityBlocks = Object.entries(analysis.entities)
    .filter(([, values]) => values.length)
    .map(([key, values]) => `<li><strong>${key}</strong>: ${values.map(escapeHtml).join(", ")}</li>`)
    .join("");

  const timeline = analysis.timeline
    .map((item) => `<div><strong>${escapeHtml(item.time)} · ${escapeHtml(item.title)}</strong><p>${escapeHtml(item.body)}</p></div>`)
    .join("");

  return `
    <div class="note-block">
      <h3>Extrahierte Indicators</h3>
      <ul class="list">${entityBlocks || "<li>Keine IPs, URLs, Hosts, Hashes oder E-Mail-Adressen extrahiert.</li>"}</ul>
    </div>
    <div class="note-block">
      <h3>False-Positive Checks</h3>
      <ul class="list">${analysis.falsePositiveChecks.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>
    </div>
    <div class="note-block">
      <h3>Timeline</h3>
      <div class="timeline">${timeline}</div>
    </div>
    <div class="note-block">
      <h3>Rohdaten</h3>
      <pre>${escapeHtml(alert.raw)}</pre>
    </div>
  `;
}

function renderPlaybook(alert, analysis) {
  const steps = analysis.playbook.length ? analysis.playbook : seniorQuestions.map((item) => item.text);
  return `
    <div class="note-block">
      <h3>Tier-1 Senior Checklist</h3>
      <ul class="check-list">
        ${steps.map((step, index) => {
          const stepId = `step-${index}`;
          return `<li><label><input type="checkbox" data-step="${stepId}" ${alert.checkedSteps?.includes(stepId) ? "checked" : ""}> <span>${escapeHtml(step)}</span></label></li>`;
        }).join("")}
      </ul>
    </div>
    <div class="note-block">
      <h3>Eskalationskriterien</h3>
      <ul class="list">
        <li>Aktive Verschluesselung, Credential Dumping, C2, Datenabfluss oder Domain-Admin-Missbrauch</li>
        <li>Privilegierter User, kritisches Asset oder bestaetigte Ausfuehrung</li>
        <li>Keine plausible Change-, Admin- oder Scanner-Erklaerung</li>
      </ul>
    </div>
  `;
}

function renderDecision(alert, analysis) {
  return `
    <div class="note-block">
      <h3>Analyst Decision</h3>
      <label>
        Deine Begruendung oder Rueckfrage
        <textarea id="analystVerdictInput" placeholder="Warum eskalierst, beobachtest oder schliesst du diesen Case?">${escapeHtml(alert.analystVerdict || "")}</textarea>
      </label>
      <button class="primary copy-button" type="button" id="saveDecision">Entscheidung speichern</button>
    </div>
    <div class="note-block">
      <h3>Was ein erfahrener Analyst hier prueft</h3>
      <ul class="list">
        <li>Ist der Alert ein Symptom eines groesseren Incidents statt ein Einzelfall?</li>
        <li>Gibt es eine harte technische Evidence oder nur eine Policy-Abweichung?</li>
        <li>Welche Entscheidung kann ich verantworten, wenn sie morgen im Incident Review gelesen wird?</li>
        <li>Welche Aktion waere riskant und braucht Approval?</li>
      </ul>
    </div>
  `;
}

function renderCaseNote(alert, analysis) {
  const checkedCount = alert.checkedSteps?.length || 0;
  const note = `Verdict: ${analysis.verdict.label}
Status: ${alert.status || "New"}
Risk: ${analysis.score}/100
Confidence: ${analysis.confidence}%
Severity: ${analysis.severity}
MITRE: ${analysis.techniques.join(", ") || analysis.tactic}

Summary:
${alert.source} alert "${alert.title}" for ${alert.entity}. ${analysis.matches.map((match) => match.label).join("; ") || "No strong malicious pattern matched."}

Red flags:
${analysis.redFlags.length ? analysis.redFlags.map((flag) => `- ${flag.label}`).join("\n") : "- No alarm-stage red flags detected"}

Missing evidence:
${analysis.missingEvidence.map((item) => `- ${item}`).join("\n")}

False-positive checks:
${analysis.falsePositiveChecks.map((item) => `- ${item}`).join("\n")}

Checklist progress: ${checkedCount}/${analysis.playbook.length || seniorQuestions.length}

Analyst decision:
${alert.analystVerdict || "No analyst decision saved yet."}

Recommended next steps:
${(analysis.playbook.length ? analysis.playbook : ["Confirm business context", "Search related events", "Document closure rationale"]).slice(0, 8).map((step, index) => `${index + 1}. ${step}`).join("\n")}`;

  return `
    <div class="note-block">
      <h3>Analyst Case Note</h3>
      <pre id="caseNoteText">${escapeHtml(note)}</pre>
      <button class="copy-button" type="button" id="copyCaseNote">In Zwischenablage kopieren</button>
    </div>
  `;
}

function updateActiveCase(patch) {
  state.alerts = state.alerts.map((alert) => (alert.id === state.activeId ? { ...alert, ...patch } : alert));
  saveState();
  render();
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

document.getElementById("loadSamples").addEventListener("click", () => {
  state.alerts = sampleAlerts.map((alert) => ({ ...alert, id: crypto.randomUUID() }));
  state.activeId = state.alerts[0]?.id || null;
  saveState();
  render();
});

document.getElementById("resetCases").addEventListener("click", () => {
  localStorage.removeItem(STORAGE_KEY);
  loadState();
  render();
});

document.getElementById("clearForm").addEventListener("click", () => {
  document.getElementById("alertForm").reset();
});

document.getElementById("alertForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const alert = {
    id: crypto.randomUUID(),
    title: document.getElementById("titleInput").value.trim(),
    source: document.getElementById("sourceInput").value,
    entity: document.getElementById("entityInput").value.trim(),
    raw: document.getElementById("rawInput").value.trim(),
    createdAt: new Date().toISOString(),
    status: "New",
    analystVerdict: "",
    checkedSteps: [],
  };
  state.alerts = [alert, ...state.alerts];
  state.activeId = alert.id;
  saveState();
  event.target.reset();
  render();
});

document.querySelector(".tabs").addEventListener("click", (event) => {
  const button = event.target.closest(".tab");
  if (!button) return;
  state.tab = button.dataset.tab;
  document.querySelectorAll(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === state.tab));
  document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.toggle("active", panel.id === state.tab));
});

document.addEventListener("click", async (event) => {
  if (event.target.matches(".status-button")) {
    updateActiveCase({ status: event.target.dataset.status });
  }

  if (event.target.id === "saveDecision") {
    updateActiveCase({ analystVerdict: document.getElementById("analystVerdictInput")?.value.trim() || "" });
  }

  if (event.target.id === "copyCaseNote") {
    const text = document.getElementById("caseNoteText")?.innerText || "";
    await navigator.clipboard.writeText(text);
    event.target.textContent = "Kopiert";
    setTimeout(() => {
      event.target.textContent = "In Zwischenablage kopieren";
    }, 1200);
  }
});

document.addEventListener("change", (event) => {
  if (!event.target.matches("[data-step]")) return;
  const active = state.alerts.find((alert) => alert.id === state.activeId);
  const current = new Set(active?.checkedSteps || []);
  if (event.target.checked) current.add(event.target.dataset.step);
  else current.delete(event.target.dataset.step);
  updateActiveCase({ checkedSteps: [...current] });
});

loadState();
render();
