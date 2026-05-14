import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const controls = [
  {
    id: "passkeys",
    name: "Passkeys and MFA",
    note: "Admins, finance, deploy keys",
    impact: 16,
    enabled: true,
  },
  {
    id: "device",
    name: "Device posture",
    note: "Disk encryption, patch age, EDR",
    impact: 12,
    enabled: true,
  },
  {
    id: "honeytokens",
    name: "Honeytokens",
    note: "Canary API keys and inbox traps",
    impact: 8,
    enabled: false,
  },
  {
    id: "egress",
    name: "Egress guardrails",
    note: "Known destinations and DNS review",
    impact: 10,
    enabled: true,
  },
  {
    id: "sessions",
    name: "Session hygiene",
    note: "Short TTL, device binding, revocation",
    impact: 9,
    enabled: false,
  },
  {
    id: "evidence",
    name: "Evidence signing",
    note: "Checksums for exports and drills",
    impact: 7,
    enabled: false,
  },
];

const assets = [
  { id: "edge", name: "Edge gateway", owner: "Network", risk: 74, state: "watch" },
  { id: "vault", name: "Secrets vault", owner: "Platform", risk: 42, state: "clear" },
  { id: "payroll", name: "Payroll app", owner: "Finance", risk: 68, state: "watch" },
  { id: "build", name: "Build runner", owner: "Dev", risk: 81, state: "watch" },
  { id: "support", name: "Support inbox", owner: "Ops", risk: 57, state: "clear" },
];

const incidents = [
  {
    id: "inc-042",
    title: "New admin session from unfamiliar ASN",
    asset: "Payroll app",
    severity: "critical",
    status: "open",
    age: "8m",
  },
  {
    id: "inc-039",
    title: "Build runner pulled unsigned package",
    asset: "Build runner",
    severity: "high",
    status: "open",
    age: "21m",
  },
  {
    id: "inc-033",
    title: "Dormant vendor account attempted login",
    asset: "Support inbox",
    severity: "medium",
    status: "open",
    age: "1h",
  },
  {
    id: "inc-028",
    title: "Honeytoken touched in staging log",
    asset: "Secrets vault",
    severity: "high",
    status: "closed",
    age: "3h",
  },
];

const accessPrincipals = [
  {
    id: "mira-admin",
    name: "Mira Chen",
    kind: "Human",
    role: "Finance admin",
    asset: "Payroll app",
    auth: "Passkey",
    lastSeen: "9m",
    risk: 78,
    status: "pending",
    reason: "New network, broad export permission",
  },
  {
    id: "build-bot",
    name: "build-runner-prod",
    kind: "Service",
    role: "Release automation",
    asset: "Build runner",
    auth: "Rotating token",
    lastSeen: "2m",
    risk: 71,
    status: "pending",
    reason: "Package publish and secret read scopes",
  },
  {
    id: "vendor-sam",
    name: "Samir Patel",
    kind: "Vendor",
    role: "Support escalation",
    asset: "Support inbox",
    auth: "Password + SMS",
    lastSeen: "42d",
    risk: 86,
    status: "pending",
    reason: "Dormant account with weak second factor",
  },
  {
    id: "ops-kai",
    name: "Kai Brooks",
    kind: "Human",
    role: "Network operator",
    asset: "Edge gateway",
    auth: "Passkey",
    lastSeen: "18m",
    risk: 34,
    status: "approved",
    reason: "Expected device and current ticket",
  },
];

const permissionDomains = [
  { name: "Privileged humans", count: 7, target: 5 },
  { name: "Service tokens", count: 13, target: 8 },
  { name: "Dormant accounts", count: 4, target: 0 },
  { name: "Shared inbox roles", count: 9, target: 6 },
];

const playbooks = [
  {
    id: "pb-secret",
    title: "Secret Exposure",
    owner: "Platform",
    target: "15 minute containment",
    severity: "high",
    steps: [
      { text: "Preserve source location, commit hash, and first-seen time.", done: true },
      { text: "Revoke exposed credential and rotate every dependent secret.", done: false },
      { text: "Search logs, CI output, and issue trackers for repeated copies.", done: false },
      { text: "Open follow-up to remove secret from history and caches.", done: false },
    ],
  },
  {
    id: "pb-admin",
    title: "Suspicious Admin Session",
    owner: "Security",
    target: "10 minute challenge",
    severity: "critical",
    steps: [
      { text: "Capture session metadata and recent admin actions.", done: true },
      { text: "Force passkey step-up and revoke untrusted sessions.", done: false },
      { text: "Temporarily reduce sensitive export and payment scopes.", done: false },
      { text: "Notify asset owner and document final account decision.", done: false },
    ],
  },
  {
    id: "pb-device",
    title: "Unknown Device",
    owner: "IT",
    target: "30 minute quarantine",
    severity: "medium",
    steps: [
      { text: "Match device fingerprint against MDM inventory.", done: false },
      { text: "Check disk encryption, patch age, and EDR heartbeat.", done: false },
      { text: "Quarantine device network access if posture is stale.", done: false },
      { text: "Close with user confirmation and ticket evidence.", done: false },
    ],
  },
];

let evidence = [
  { time: "09:12", text: "Payroll admin session challenged with passkey step-up." },
  { time: "09:21", text: "Build runner dependency review assigned to Dev owner." },
  { time: "09:34", text: "Support inbox vendor account marked for removal." },
];

let activeIncidentFilter = "all";
let activePlaybookId = "pb-admin";
let playbookTimerSeconds = 0;
let playbookTimerId = null;
let lastFindings = [];

const statusGrid = $("#statusGrid");
const controlList = $("#controlList");
const incidentList = $("#incidentList");
const assetList = $("#assetList");
const evidenceList = $("#evidenceList");

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function recordEvidence(text) {
  const now = new Date();
  evidence = [
    {
      time: now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      text,
    },
    ...evidence,
  ].slice(0, 8);
  renderEvidence();
}

function calculateRisk() {
  const controlReduction = controls
    .filter((control) => control.enabled)
    .reduce((sum, control) => sum + control.impact, 0);
  const assetPressure = Math.round(
    assets.reduce((sum, asset) => sum + asset.risk, 0) / assets.length / 4,
  );
  return clamp(92 + assetPressure - controlReduction, 8, 99);
}

function renderStatus() {
  const risk = calculateRisk();
  const openIncidents = incidents.filter((incident) => incident.status === "open").length;
  const guarded = controls.filter((control) => control.enabled).length;
  const isolated = assets.filter((asset) => asset.state === "isolated").length;

  $("#topRisk").textContent = risk;
  statusGrid.innerHTML = [
    { label: "Risk score", value: risk, meter: 100 - risk },
    { label: "Open incidents", value: openIncidents, meter: openIncidents * 22 },
    { label: "Active controls", value: `${guarded}/${controls.length}`, meter: (guarded / controls.length) * 100 },
    { label: "Isolated assets", value: isolated, meter: isolated * 24 },
  ]
    .map(
      (stat) => `
      <article class="stat-card">
        <span>${stat.label}</span>
        <strong>${stat.value}</strong>
        <div class="stat-meter" aria-hidden="true"><i style="--value:${clamp(stat.meter, 8, 100)}%"></i></div>
      </article>
    `,
    )
    .join("");
}

function renderControls() {
  const enabled = controls.filter((control) => control.enabled).length;
  $("#enabledCount").textContent = `${enabled} active`;
  controlList.innerHTML = controls
    .map(
      (control) => `
      <article class="control-item">
        <div>
          <div class="control-title">${control.name}</div>
          <div class="control-meta">${control.note}</div>
        </div>
        <label class="switch" aria-label="Toggle ${control.name}">
          <input type="checkbox" data-control="${control.id}" ${control.enabled ? "checked" : ""} />
          <span></span>
        </label>
      </article>
    `,
    )
    .join("");
}

function renderIncidents() {
  const filtered = incidents.filter((incident) => {
    if (activeIncidentFilter === "all") return true;
    if (activeIncidentFilter === "critical") return incident.severity === "critical";
    return incident.status === "open";
  });

  $("#incidentCount").textContent = `${incidents.filter((incident) => incident.status === "open").length} open`;
  incidentList.innerHTML = filtered
    .map(
      (incident) => `
      <article class="incident-item">
        <div>
          <div class="incident-title">
            <span class="severity ${incident.severity}">${incident.severity}</span>
            ${incident.title}
          </div>
          <div class="incident-meta">${incident.asset} / ${incident.age} / ${incident.status}</div>
        </div>
        <button class="text-button" type="button" data-close="${incident.id}">
          ${incident.status === "open" ? "Close" : "Reopen"}
        </button>
      </article>
    `,
    )
    .join("");
}

function renderAssets() {
  assetList.innerHTML = assets
    .map(
      (asset) => `
      <article class="asset-item">
        <div>
          <div class="asset-title">${asset.name}</div>
          <div class="asset-meta">${asset.owner} / ${asset.state}</div>
          <div class="risk-bar" aria-hidden="true"><i style="--risk:${asset.risk}%"></i></div>
        </div>
        <button class="text-button" type="button" data-isolate="${asset.id}">
          ${asset.state === "isolated" ? "Restore" : "Isolate"}
        </button>
      </article>
    `,
    )
    .join("");
}

function renderEvidence() {
  evidenceList.innerHTML = evidence
    .map(
      (item) => `
      <li>
        ${item.text}
        <span>${item.time}</span>
      </li>
    `,
    )
    .join("");
}

function renderDashboard() {
  renderStatus();
  renderControls();
  renderIncidents();
  renderAssets();
  renderEvidence();
  renderAccessReview();
}

function calculateAccessScore() {
  const pending = accessPrincipals.filter((principal) => principal.status === "pending").length;
  const highRisk = accessPrincipals.filter((principal) => principal.risk >= 70 && principal.status !== "suspended").length;
  const standingPressure = permissionDomains.reduce(
    (sum, domain) => sum + Math.max(0, domain.count - domain.target) * 6,
    0,
  );
  return clamp(pending * 12 + highRisk * 14 + standingPressure, 0, 99);
}

function renderAccessReview() {
  if (!$("#principalList")) return;
  const pending = accessPrincipals.filter((principal) => principal.status === "pending").length;
  $("#reviewOpenCount").textContent = `${pending} pending`;
  $("#reviewScore").textContent = calculateAccessScore();
  $("#permissionGrid").innerHTML = permissionDomains
    .map((domain) => {
      const over = Math.max(0, domain.count - domain.target);
      return `
      <article class="permission-item">
        <div>
          <strong>${domain.name}</strong>
          <span>${domain.count} current / ${domain.target} target</span>
        </div>
        <span class="severity ${over > 3 ? "high" : over ? "medium" : ""}">${over ? `+${over}` : "ok"}</span>
      </article>
    `;
    })
    .join("");

  $("#principalList").innerHTML = accessPrincipals
    .map((principal) => {
      const riskClass = principal.risk >= 70 ? "high" : principal.risk >= 45 ? "medium" : "";
      return `
      <article class="principal-item">
        <div>
          <div class="principal-title">
            <span class="principal-risk ${riskClass}">${principal.risk}</span>
            ${principal.name}
          </div>
          <div class="principal-meta">
            ${principal.kind} / ${principal.role} / ${principal.asset} / ${principal.auth} / ${principal.lastSeen}
          </div>
          <div>${principal.reason}</div>
        </div>
        <div class="principal-actions">
          <button type="button" data-principal-action="approve" data-principal-id="${principal.id}">Approve</button>
          <button type="button" data-principal-action="stepup" data-principal-id="${principal.id}">Step-up</button>
          <button type="button" data-principal-action="suspend" data-principal-id="${principal.id}">Suspend</button>
        </div>
      </article>
    `;
    })
    .join("");
}

function selectedPlaybook() {
  return playbooks.find((playbook) => playbook.id === activePlaybookId) ?? playbooks[0];
}

function renderPlaybooks() {
  if (!$("#playbookCardList")) return;
  $("#playbookCount").textContent = `${playbooks.length} ready`;
  $("#playbookCardList").innerHTML = playbooks
    .map((playbook) => {
      const done = playbook.steps.filter((step) => step.done).length;
      const percent = Math.round((done / playbook.steps.length) * 100);
      return `
      <button class="playbook-card ${playbook.id === activePlaybookId ? "is-active" : ""}" type="button" data-playbook="${playbook.id}">
        <div class="playbook-title">
          <span class="severity ${playbook.severity}">${playbook.severity}</span>
          ${playbook.title}
        </div>
        <div class="playbook-meta">${playbook.owner} / ${playbook.target} / ${done} of ${playbook.steps.length}</div>
        <progress max="100" value="${percent}" aria-label="${playbook.title} completion"></progress>
      </button>
    `;
    })
    .join("");

  const playbook = selectedPlaybook();
  $("#playbookDetailTitle").textContent = playbook.title;
  $("#playbookMeta").textContent = `${playbook.owner} owned / ${playbook.target} / ${playbook.severity} severity`;
  $("#stepList").innerHTML = playbook.steps
    .map(
      (step, index) => `
      <article class="step-item ${step.done ? "is-done" : ""}">
        <div>
          <div class="step-title"><span>${index + 1}</span>${step.text}</div>
          <div class="step-meta">${step.done ? "Captured in run log" : "Waiting on owner"}</div>
        </div>
        <button type="button" data-step="${index}">${step.done ? "Undo" : "Done"}</button>
      </article>
    `,
    )
    .join("");
  $("#playbookTimer").textContent = formatTimer(playbookTimerSeconds);
}

function formatTimer(seconds) {
  const minutes = String(Math.floor(seconds / 60)).padStart(2, "0");
  const remaining = String(seconds % 60).padStart(2, "0");
  return `${minutes}:${remaining}`;
}

document.addEventListener("change", (event) => {
  const controlId = event.target?.dataset?.control;
  if (!controlId) return;
  const control = controls.find((item) => item.id === controlId);
  control.enabled = event.target.checked;
  recordEvidence(`${control.name} ${control.enabled ? "enabled" : "disabled"}.`);
  renderDashboard();
});

document.addEventListener("click", (event) => {
  const viewButton = event.target.closest("[data-view]");
  if (viewButton) {
    setActiveView(viewButton.dataset.view);
    return;
  }

  const modeButton = event.target.closest("[data-filter]");
  if (modeButton) {
    activeIncidentFilter = modeButton.dataset.filter;
    $$(".mode-button").forEach((button) => button.classList.toggle("is-active", button === modeButton));
    renderIncidents();
    return;
  }

  const closeId = event.target.closest("[data-close]")?.dataset.close;
  if (closeId) {
    const incident = incidents.find((item) => item.id === closeId);
    incident.status = incident.status === "open" ? "closed" : "open";
    recordEvidence(`${incident.id} ${incident.status === "open" ? "reopened" : "closed"}.`);
    renderDashboard();
    return;
  }

  const isolateId = event.target.closest("[data-isolate]")?.dataset.isolate;
  if (isolateId) {
    const asset = assets.find((item) => item.id === isolateId);
    const isolating = asset.state !== "isolated";
    asset.state = isolating ? "isolated" : "watch";
    asset.risk = clamp(asset.risk + (isolating ? -23 : 17), 8, 96);
    recordEvidence(`${asset.name} ${isolating ? "isolated" : "restored to watch"}.`);
    renderDashboard();
    return;
  }

  const principalButton = event.target.closest("[data-principal-action]");
  if (principalButton) {
    const principal = accessPrincipals.find((item) => item.id === principalButton.dataset.principalId);
    if (!principal) return;
    const action = principalButton.dataset.principalAction;
    if (action === "approve") {
      principal.status = "approved";
      principal.risk = clamp(principal.risk - 24, 5, 99);
      principal.reason = "Access reviewed and approved with current business need.";
    }
    if (action === "stepup") {
      principal.status = "step-up";
      principal.risk = clamp(principal.risk - 12, 5, 99);
      principal.reason = "Step-up authentication required before sensitive action.";
    }
    if (action === "suspend") {
      principal.status = "suspended";
      principal.risk = 9;
      principal.reason = "Access suspended until owner re-approves scope.";
    }
    recordEvidence(`${principal.name} access marked ${principal.status}.`);
    renderDashboard();
    return;
  }

  const playbookButton = event.target.closest("[data-playbook]");
  if (playbookButton) {
    activePlaybookId = playbookButton.dataset.playbook;
    playbookTimerSeconds = 0;
    renderPlaybooks();
    return;
  }

  const stepButton = event.target.closest("[data-step]");
  if (stepButton) {
    const playbook = selectedPlaybook();
    const step = playbook.steps[Number(stepButton.dataset.step)];
    step.done = !step.done;
    recordEvidence(`${playbook.title} step ${step.done ? "completed" : "reopened"}: ${step.text}`);
    renderPlaybooks();
  }
});

$("#addDrill").addEventListener("click", () => {
  const open = incidents.find((incident) => incident.status === "open");
  if (open) {
    recordEvidence(`Drill started against ${open.asset}: owner paged, session snapshot captured.`);
  } else {
    recordEvidence("Clean-room response drill started with tabletop checklist.");
  }
});

$("#downloadReport").addEventListener("click", () => {
  const report = {
    generatedAt: new Date().toISOString(),
    risk: calculateRisk(),
    controls,
    assets,
    incidents,
    accessPrincipals,
    permissionDomains,
    playbooks,
    evidence,
  };
  downloadText("lockforge-evidence-report.json", JSON.stringify(report, null, 2), "application/json");
  recordEvidence("Evidence report exported.");
});

$("#reviewHighRisk").addEventListener("click", () => {
  accessPrincipals.forEach((principal) => {
    if (principal.risk >= 70 && principal.status !== "suspended") {
      principal.status = "flagged";
      principal.reason = `${principal.reason} / flagged for owner decision`;
    }
  });
  recordEvidence("High-risk access principals flagged for owner review.");
  renderDashboard();
});

$("#exportAccessReview").addEventListener("click", () => {
  const review = {
    generatedAt: new Date().toISOString(),
    reviewScore: calculateAccessScore(),
    permissionDomains,
    principals: accessPrincipals,
  };
  downloadText("lockforge-access-review.json", JSON.stringify(review, null, 2), "application/json");
  recordEvidence("Access review exported.");
});

$("#startPlaybookTimer").addEventListener("click", () => {
  if (playbookTimerId) {
    clearInterval(playbookTimerId);
    playbookTimerId = null;
    recordEvidence(`${selectedPlaybook().title} timer paused at ${formatTimer(playbookTimerSeconds)}.`);
  } else {
    playbookTimerId = setInterval(() => {
      playbookTimerSeconds += 1;
      $("#playbookTimer").textContent = formatTimer(playbookTimerSeconds);
    }, 1000);
    recordEvidence(`${selectedPlaybook().title} timer started.`);
  }
});

$("#exportPlaybook").addEventListener("click", () => {
  const playbook = selectedPlaybook();
  const report = {
    generatedAt: new Date().toISOString(),
    elapsed: formatTimer(playbookTimerSeconds),
    playbook,
  };
  downloadText(`lockforge-${playbook.id}-runbook.json`, JSON.stringify(report, null, 2), "application/json");
  recordEvidence(`${playbook.title} runbook exported.`);
});

function setActiveView(viewId) {
  $$(".view").forEach((view) => view.classList.toggle("is-active", view.id === viewId));
  $$(".nav-button").forEach((button) => button.classList.toggle("is-active", button.dataset.view === viewId));
  location.hash = viewId;
  if (viewId === "studio") {
    requestAnimationFrame(resizeModelRenderer);
  }
}

function downloadText(filename, text, type = "text/plain") {
  const blob = new Blob([text], { type });
  downloadBlob(filename, blob);
}

function downloadBlob(filename, blob) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 2500);
}

const scanPatterns = [
  {
    name: "AWS access key",
    severity: "high",
    action: "Disable the key, rotate dependent credentials, and review CloudTrail.",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    weight: 34,
  },
  {
    name: "Private key block",
    severity: "high",
    action: "Revoke the key pair and remove the file from history.",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    weight: 40,
  },
  {
    name: "JWT",
    severity: "medium",
    action: "Expire the session and check audience, issuer, and TTL.",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    weight: 18,
  },
  {
    name: "Slack token",
    severity: "high",
    action: "Revoke the app token and inspect workspace audit logs.",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
    weight: 32,
  },
  {
    name: "GitHub token",
    severity: "high",
    action: "Revoke the token, review repository access, and inspect audit events.",
    regex: /\bgh[pousr]_[A-Za-z0-9_]{30,}\b/g,
    weight: 34,
  },
  {
    name: "Stripe secret key",
    severity: "high",
    action: "Roll the key from the dashboard and review recent payment events.",
    regex: /\bsk_(?:live|test)_[A-Za-z0-9]{20,}\b/g,
    weight: 36,
  },
  {
    name: "Google API key",
    severity: "medium",
    action: "Restrict the key by app, API, and network before rotating.",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    weight: 20,
  },
  {
    name: "Basic authorization",
    severity: "medium",
    action: "Remove the header from logs and rotate the underlying password.",
    regex: /\bAuthorization:\s*Basic\s+[A-Za-z0-9+/=]{18,}/gi,
    weight: 18,
  },
  {
    name: "Secret assignment",
    severity: "medium",
    action: "Move the value to a managed secret store and rotate it.",
    regex: /\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*["']?[A-Za-z0-9_./+=-]{12,}/gi,
    weight: 20,
  },
];

$("#scanSecrets").addEventListener("click", runSecretScan);
$("#clearSecrets").addEventListener("click", () => {
  $("#secretInput").value = "";
  renderFindings([]);
  renderHeaderAudit("");
});
$("#redactSecrets").addEventListener("click", () => {
  const redacted = redactSecrets($("#secretInput").value);
  $("#secretInput").value = redacted;
  renderFindings([]);
  renderHeaderAudit(redacted);
  recordEvidence("Scanner redacted matching secret patterns in local text.");
});
$("#exportSanitized").addEventListener("click", () => {
  const redacted = redactSecrets($("#secretInput").value);
  downloadText("lockforge-sanitized.txt", redacted, "text/plain");
  recordEvidence("Sanitized scanner text exported.");
});
$("#loadSample").addEventListener("click", () => {
  $("#secretInput").value = [
    "DEPLOY_TOKEN=replace-this-before-production",
    "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWVsZC10ZXN0In0.pT4T5v9lFpXEx7ah5nbfYYxjeWgjdm0s9pQmY2U11AA",
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options: nosniff",
    "notes=sample values only",
  ].join("\n");
  runSecretScan();
});

function runSecretScan() {
  const input = $("#secretInput").value;
  lastFindings = collectFindings(input);
  renderFindings(lastFindings);
  renderHeaderAudit(input);
  recordEvidence(`Local secret scan completed with ${lastFindings.length} finding${lastFindings.length === 1 ? "" : "s"}.`);
}

function collectFindings(input) {
  const findings = [];
  for (const pattern of scanPatterns) {
    const matches = [...input.matchAll(pattern.regex)];
    for (const match of matches) {
      const before = input.slice(0, match.index);
      const line = before.split(/\r?\n/).length;
      findings.push({
        name: pattern.name,
        severity: pattern.severity,
        action: pattern.action,
        line,
        weight: pattern.weight,
        value: maskFinding(match[0]),
        raw: match[0],
      });
    }
  }
  return findings;
}

const securityHeaders = [
  "Content-Security-Policy",
  "Strict-Transport-Security",
  "X-Content-Type-Options",
  "Referrer-Policy",
  "Permissions-Policy",
];

function renderHeaderAudit(input) {
  $("#headerAudit").innerHTML = securityHeaders
    .map((header) => {
      const present = new RegExp(`^${header}:`, "im").test(input);
      return `
      <article class="header-item ${present ? "present" : "missing"}">
        <strong>${header}</strong>
        <span>${present ? "present" : "missing"}</span>
      </article>
    `;
    })
    .join("");
}

function redactSecrets(input) {
  let output = input;
  for (const pattern of scanPatterns) {
    output = output.replace(pattern.regex, `[REDACTED:${pattern.name.toUpperCase().replaceAll(" ", "_")}]`);
  }
  return output;
}

function maskFinding(value) {
  const compact = value.replace(/\s+/g, " ");
  if (compact.length < 18) return compact;
  return `${compact.slice(0, 9)}...${compact.slice(-5)}`;
}

function renderFindings(findings) {
  $("#findingCount").textContent = `${findings.length} found`;
  const score = clamp(findings.reduce((sum, finding) => sum + finding.weight, 0), 0, 99);
  $("#leakScore").textContent = score;
  $("#findingList").innerHTML = findings.length
    ? findings
        .map(
          (finding) => `
      <article class="finding-item ${finding.severity}">
        <div class="finding-title">
          <span class="severity">${finding.severity}</span>
          ${finding.name}
        </div>
        <div class="finding-meta">Line ${finding.line} / ${finding.value}</div>
        <div>${finding.action}</div>
      </article>
    `,
        )
        .join("")
    : `<article class="finding-item"><div class="finding-title">No exposed secrets found</div><div class="finding-meta">Paste text and run a scan.</div></article>`;
}

const signalCanvas = $("#signalCanvas");
const signalCtx = signalCanvas.getContext("2d");
const signalNodes = [
  [0.08, 0.22],
  [0.28, 0.34],
  [0.43, 0.18],
  [0.64, 0.38],
  [0.82, 0.22],
  [0.2, 0.72],
  [0.49, 0.78],
  [0.78, 0.68],
];

function drawSignalWall(time = 0) {
  const width = signalCanvas.width;
  const height = signalCanvas.height;
  signalCtx.clearRect(0, 0, width, height);
  signalCtx.fillStyle = "#080b09";
  signalCtx.fillRect(0, 0, width, height);
  signalCtx.strokeStyle = "rgba(238, 232, 213, 0.08)";
  signalCtx.lineWidth = 1;
  for (let x = 0; x < width; x += 42) {
    signalCtx.beginPath();
    signalCtx.moveTo(x, 0);
    signalCtx.lineTo(x, height);
    signalCtx.stroke();
  }
  for (let y = 0; y < height; y += 42) {
    signalCtx.beginPath();
    signalCtx.moveTo(0, y);
    signalCtx.lineTo(width, y);
    signalCtx.stroke();
  }

  const points = signalNodes.map(([x, y]) => [x * width, y * height]);
  signalCtx.lineWidth = 2;
  for (let i = 0; i < points.length - 1; i += 1) {
    const [x1, y1] = points[i];
    const [x2, y2] = points[(i + 2) % points.length];
    signalCtx.strokeStyle = i % 3 === 0 ? "rgba(216, 135, 63, 0.36)" : "rgba(130, 164, 162, 0.28)";
    signalCtx.beginPath();
    signalCtx.moveTo(x1, y1);
    signalCtx.lineTo(x2, y2);
    signalCtx.stroke();

    const progress = (time / 1200 + i * 0.17) % 1;
    signalCtx.fillStyle = i % 3 === 0 ? "#d8873f" : "#b7f65d";
    signalCtx.beginPath();
    signalCtx.arc(x1 + (x2 - x1) * progress, y1 + (y2 - y1) * progress, 3.8, 0, Math.PI * 2);
    signalCtx.fill();
  }

  points.forEach(([x, y], index) => {
    signalCtx.fillStyle = index === 3 ? "#ef5d49" : "#eee8d5";
    signalCtx.beginPath();
    signalCtx.arc(x, y, index === 3 ? 8 : 5, 0, Math.PI * 2);
    signalCtx.fill();
    signalCtx.strokeStyle = "rgba(183, 246, 93, 0.38)";
    signalCtx.beginPath();
    signalCtx.arc(x, y, 16 + Math.sin(time / 400 + index) * 3, 0, Math.PI * 2);
    signalCtx.stroke();
  });
  requestAnimationFrame(drawSignalWall);
}

renderDashboard();
renderFindings([]);
renderHeaderAudit("");
renderPlaybooks();
requestAnimationFrame(drawSignalWall);

const modelCanvas = $("#modelCanvas");
const scene = new THREE.Scene();
scene.background = new THREE.Color(0x070a08);

const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 1000);
camera.position.set(110, 92, 120);

const renderer = new THREE.WebGLRenderer({ canvas: modelCanvas, antialias: true, alpha: false });
renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = THREE.PCFSoftShadowMap;

const orbit = new OrbitControls(camera, modelCanvas);
orbit.enableDamping = true;
orbit.autoRotate = true;
orbit.autoRotateSpeed = 0.75;
orbit.target.set(0, 10, 0);

const ambient = new THREE.HemisphereLight(0xf3ead1, 0x24302b, 2.4);
scene.add(ambient);

const keyLight = new THREE.DirectionalLight(0xffffff, 2.8);
keyLight.position.set(70, 100, 40);
keyLight.castShadow = true;
keyLight.shadow.mapSize.set(2048, 2048);
scene.add(keyLight);

const rimLight = new THREE.PointLight(0xd8873f, 25, 240);
rimLight.position.set(-70, 40, -70);
scene.add(rimLight);

const platform = new THREE.Mesh(
  new THREE.BoxGeometry(180, 2, 140),
  new THREE.MeshStandardMaterial({ color: 0x111610, roughness: 0.78, metalness: 0.1 }),
);
platform.receiveShadow = true;
platform.position.y = -1.2;
scene.add(platform);

const grid = new THREE.GridHelper(180, 18, 0xb7f65d, 0x3e4b3b);
grid.position.y = 0.02;
scene.add(grid);

const modelGroup = new THREE.Group();
scene.add(modelGroup);

const materials = {
  graphite: new THREE.MeshStandardMaterial({ color: 0x2a302b, roughness: 0.54, metalness: 0.16 }),
  copper: new THREE.MeshStandardMaterial({ color: 0xd8873f, roughness: 0.42, metalness: 0.2 }),
  safety: new THREE.MeshStandardMaterial({ color: 0xb7f65d, roughness: 0.5, metalness: 0.08 }),
  ivory: new THREE.MeshStandardMaterial({ color: 0xf3ead1, roughness: 0.58, metalness: 0.05 }),
};

const selectionMaterial = new THREE.MeshBasicMaterial({ color: 0xb7f65d, wireframe: true });
const selectionBox = new THREE.BoxHelper(new THREE.Object3D(), 0xb7f65d);
selectionBox.visible = false;
scene.add(selectionBox);

let parts = [];
let selectedPartId = null;
let activeColor = "graphite";
let partCounter = 0;

const raycaster = new THREE.Raycaster();
const pointer = new THREE.Vector2();

function createPart(name, geometry, position = new THREE.Vector3(), color = activeColor) {
  geometry.computeVertexNormals();
  geometry.computeBoundingBox();
  const size = new THREE.Vector3();
  geometry.boundingBox.getSize(size);
  const mesh = new THREE.Mesh(geometry, materials[color]);
  mesh.position.copy(position);
  mesh.castShadow = true;
  mesh.receiveShadow = true;
  mesh.userData.partId = `part-${partCounter += 1}`;
  modelGroup.add(mesh);

  const part = {
    id: mesh.userData.partId,
    name,
    mesh,
    color,
    baseSize: {
      width: Math.max(size.x, 1),
      height: Math.max(size.y, 1),
      depth: Math.max(size.z, 1),
    },
  };
  parts.push(part);
  selectPart(part.id);
  renderParts();
  updateModelStats();
  return part;
}

function boxPart(name, width, height, depth, x = 0, z = 0, color = activeColor) {
  return createPart(name, new THREE.BoxGeometry(width, height, depth), new THREE.Vector3(x, height / 2, z), color);
}

function cylinderPart(name, radius, height, x = 0, z = 0, color = activeColor) {
  return createPart(
    name,
    new THREE.CylinderGeometry(radius, radius, height, 64),
    new THREE.Vector3(x, height / 2, z),
    color,
  );
}

function conePart(name, radius, height, x = 0, z = 0, color = activeColor) {
  return createPart(
    name,
    new THREE.ConeGeometry(radius, height, 64),
    new THREE.Vector3(x, height / 2, z),
    color,
  );
}

function ringPart(name, major, tube, x = 0, z = 0, color = activeColor) {
  const geometry = new THREE.TorusGeometry(major, tube, 18, 72);
  geometry.rotateX(Math.PI / 2);
  return createPart(name, geometry, new THREE.Vector3(x, tube + 1, z), color);
}

function platePart(name, width, height, depth, x = 0, z = 0, color = activeColor) {
  return createPart(name, plateWithHolesGeometry(width, depth, height), new THREE.Vector3(x, 0, z), color);
}

function labelBars(x = 0, z = 0, color = "ivory") {
  boxPart("Label base", 54, 2.6, 14, x, z, color);
  const bars = [-18, -11, -5, 4, 12, 19];
  bars.forEach((barX, index) => {
    boxPart(`Raised code ${index + 1}`, index % 2 ? 2 : 3.4, 2.2, 10, x + barX, z, "graphite");
  });
}

function plateWithHolesGeometry(width, depth, height) {
  const w = width / 2;
  const d = depth / 2;
  const radius = Math.min(width, depth) > 46 ? 4 : 2.8;
  const insetX = Math.max(10, Math.min(18, width * 0.18));
  const insetZ = Math.max(6, Math.min(14, depth * 0.22));
  const shape = new THREE.Shape();
  shape.moveTo(-w, -d);
  shape.lineTo(w, -d);
  shape.lineTo(w, d);
  shape.lineTo(-w, d);
  shape.lineTo(-w, -d);

  const holeCenters =
    depth > 28
      ? [
          [-w + insetX, -d + insetZ],
          [w - insetX, -d + insetZ],
          [-w + insetX, d - insetZ],
          [w - insetX, d - insetZ],
        ]
      : [
          [-w + insetX, 0],
          [w - insetX, 0],
        ];

  holeCenters.forEach(([holeX, holeZ]) => {
    const hole = new THREE.Path();
    hole.absarc(holeX, holeZ, radius, 0, Math.PI * 2, false);
    shape.holes.push(hole);
  });

  const geometry = new THREE.ExtrudeGeometry(shape, {
    depth: height,
    bevelEnabled: true,
    bevelThickness: Math.min(0.8, height * 0.18),
    bevelSize: Math.min(0.8, height * 0.18),
    bevelSegments: 2,
    curveSegments: 32,
  });
  geometry.rotateX(-Math.PI / 2);
  geometry.computeVertexNormals();
  return geometry;
}

function wedgeGeometry(width, height, depth) {
  const w = width / 2;
  const d = depth / 2;
  const vertices = new Float32Array([
    -w, 0, -d, w, 0, -d, w, 0, d,
    -w, 0, -d, w, 0, d, -w, 0, d,
    -w, 0, -d, w, 0, -d, w, height, d,
    -w, 0, -d, w, height, d, -w, height, d,
    -w, 0, d, w, 0, d, w, height, d,
    -w, 0, d, w, height, d, -w, height, d,
    -w, 0, -d, -w, height, d, -w, 0, d,
    w, 0, -d, w, 0, d, w, height, d,
    -w, height, d, w, height, d, w, 0, -d,
    -w, height, d, w, 0, -d, -w, 0, -d,
  ]);
  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute("position", new THREE.BufferAttribute(vertices, 3));
  return geometry;
}

function loadTemplate(template) {
  clearModelParts();
  if (template === "badge") {
    platePart("Badge face", 62, 3, 38, 0, 0, "graphite");
    ringPart("Key ring", 8, 2, -22, -24, "copper");
    labelBars(7, 0, "ivory");
  }
  if (template === "sensor") {
    platePart("Sensor base with holes", 70, 4, 48, 0, 0, "graphite");
    cylinderPart("Left standoff", 5, 12, -22, -12, "safety");
    cylinderPart("Right standoff", 5, 12, 22, -12, "safety");
    boxPart("Cable keeper", 44, 6, 8, 0, 20, "copper");
  }
  if (template === "camera") {
    createPart("Camera wedge", wedgeGeometry(70, 28, 54), new THREE.Vector3(0, 0, 0), "graphite");
    boxPart("Back stop", 74, 18, 5, 0, 29, "copper");
    cylinderPart("Tripod boss", 7, 8, 0, 0, "safety");
  }
  if (template === "seal") {
    cylinderPart("Seal disk", 24, 4, 0, 0, "copper");
    ringPart("Pull ring", 13, 2, 0, -22, "safety");
    boxPart("Serial plate", 34, 2, 8, 0, 8, "ivory");
  }
  if (template === "cable") {
    platePart("Cable tag body", 82, 3, 18, 0, 0, "safety");
    boxPart("Write-on rail", 46, 2.4, 8, 0, 0, "ivory");
    ringPart("Zip tie eyelet", 7, 1.8, -33, 0, "copper");
    ringPart("Zip tie eyelet", 7, 1.8, 33, 0, "copper");
  }
  if (template === "plate") {
    platePart("Wall plate with holes", 96, 5, 64, 0, 0, "graphite");
    boxPart("Raised device shelf", 58, 7, 28, 0, -4, "copper");
    cylinderPart("Left alignment post", 4, 9, -24, 18, "safety");
    cylinderPart("Right alignment post", 4, 9, 24, 18, "safety");
    labelBars(0, -24, "ivory");
  }
  selectPart(parts[0]?.id ?? null);
  recordEvidence(`Print studio loaded ${template} template.`);
}

function clearModelParts() {
  parts.forEach((part) => {
    part.mesh.geometry.dispose();
    modelGroup.remove(part.mesh);
  });
  parts = [];
  selectedPartId = null;
  selectionBox.visible = false;
  renderParts();
  updateModelStats();
}

function selectedPart() {
  return parts.find((part) => part.id === selectedPartId);
}

function selectPart(id) {
  selectedPartId = id;
  const part = selectedPart();
  selectionBox.visible = Boolean(part);
  if (part) {
    selectionBox.setFromObject(part.mesh);
    $("#selectedPartLabel").textContent = part.name;
    syncDimensionControls(part);
  } else {
    $("#selectedPartLabel").textContent = "No part selected";
  }
  renderParts();
}

function syncDimensionControls(part) {
  const width = Math.round(part.baseSize.width * part.mesh.scale.x);
  const height = Math.round(part.baseSize.height * part.mesh.scale.y);
  const depth = Math.round(part.baseSize.depth * part.mesh.scale.z);
  setRangeValue("partWidth", width);
  setRangeValue("partHeight", height);
  setRangeValue("partDepth", depth);
}

function setRangeValue(id, value) {
  const input = $(`#${id}`);
  input.value = clamp(value, Number(input.min), Number(input.max));
  $(`#${id}Value`).textContent = input.value;
}

function updateSelectedDimensions() {
  const part = selectedPart();
  if (!part) return;
  const width = Number($("#partWidth").value);
  const height = Number($("#partHeight").value);
  const depth = Number($("#partDepth").value);
  part.mesh.scale.set(width / part.baseSize.width, height / part.baseSize.height, depth / part.baseSize.depth);
  part.mesh.position.y = height / 2;
  $("#partWidthValue").textContent = width;
  $("#partHeightValue").textContent = height;
  $("#partDepthValue").textContent = depth;
  selectionBox.setFromObject(part.mesh);
  renderParts();
  updateModelStats();
}

function renderParts() {
  $("#partsList").innerHTML = parts.length
    ? parts
        .map((part) => {
          const width = Math.round(part.baseSize.width * part.mesh.scale.x);
          const height = Math.round(part.baseSize.height * part.mesh.scale.y);
          const depth = Math.round(part.baseSize.depth * part.mesh.scale.z);
          return `
      <article class="part-item ${part.id === selectedPartId ? "is-active" : ""}" data-part="${part.id}">
        <div>
          <strong>${part.name}</strong>
          <span>${width} x ${height} x ${depth} mm</span>
        </div>
        <span>${part.color}</span>
      </article>
    `;
        })
        .join("")
    : `<article class="part-item"><div><strong>No parts</strong><span>Choose a template or primitive.</span></div></article>`;
}

function updateModelStats() {
  const triangles = collectTriangles().length;
  $("#modelStats").textContent = `${parts.length} part${parts.length === 1 ? "" : "s"} / ${triangles} tris`;
  renderModelHealth(triangles);
}

function modelBounds() {
  if (!parts.length) return null;
  const bounds = new THREE.Box3();
  parts.forEach((part) => {
    part.mesh.updateWorldMatrix(true, false);
    const partBounds = new THREE.Box3().setFromObject(part.mesh);
    bounds.union(partBounds);
  });
  const size = new THREE.Vector3();
  bounds.getSize(size);
  return { bounds, size };
}

function modelHealthChecks(triangles = collectTriangles().length) {
  const model = modelBounds();
  if (!model) {
    return [
      { state: "fail", label: "No geometry", detail: "Add a template or primitive before export." },
      { state: "warn", label: "No manifest", detail: "Model metadata will export after parts exist." },
    ];
  }
  const minPartWall = Math.min(
    ...parts.map((part) => {
      const width = part.baseSize.width * part.mesh.scale.x;
      const height = part.baseSize.height * part.mesh.scale.y;
      const depth = part.baseSize.depth * part.mesh.scale.z;
      return Math.min(width, height, depth);
    }),
  );
  const fitsBench = model.size.x <= 180 && model.size.z <= 140;
  const onBed = model.bounds.min.y >= -0.02;
  const triangleState = triangles > 120000 ? "warn" : "ok";
  return [
    {
      state: fitsBench ? "ok" : "warn",
      label: "Bed footprint",
      detail: `${Math.round(model.size.x)} x ${Math.round(model.size.z)} mm on the bench.`,
    },
    {
      state: minPartWall >= 1.2 ? "ok" : "warn",
      label: "Thin detail",
      detail: `${formatNumber(minPartWall)} mm smallest exported dimension.`,
    },
    {
      state: onBed ? "ok" : "fail",
      label: "Build plate",
      detail: onBed ? "All parts sit above the print bed." : "A part dips below the print bed.",
    },
    {
      state: triangleState,
      label: "Mesh weight",
      detail: `${triangles} triangles before export.`,
    },
  ];
}

function renderModelHealth(triangles) {
  if (!$("#modelHealth")) return;
  $("#modelHealth").innerHTML = modelHealthChecks(triangles)
    .map(
      (check) => `
      <article class="health-item">
        <span class="health-light ${check.state === "ok" ? "" : check.state}">${check.state === "ok" ? "OK" : "!"}</span>
        <div>
          <div class="health-title">${check.label}</div>
          <div class="health-meta">${check.detail}</div>
        </div>
      </article>
    `,
    )
    .join("");
}

function modelManifest() {
  const triangles = collectTriangles().length;
  const model = modelBounds();
  return {
    generatedAt: new Date().toISOString(),
    units: "millimeter",
    dimensions: model
      ? {
          width: formatNumber(model.size.x),
          height: formatNumber(model.size.y),
          depth: formatNumber(model.size.z),
        }
      : null,
    triangleCount: triangles,
    checks: modelHealthChecks(triangles),
    parts: parts.map((part) => ({
      name: part.name,
      color: part.color,
      dimensions: {
        width: formatNumber(part.baseSize.width * part.mesh.scale.x),
        height: formatNumber(part.baseSize.height * part.mesh.scale.y),
        depth: formatNumber(part.baseSize.depth * part.mesh.scale.z),
      },
      position: {
        x: formatNumber(part.mesh.position.x),
        y: formatNumber(part.mesh.position.y),
        z: formatNumber(part.mesh.position.z),
      },
    })),
  };
}

function resizeModelRenderer() {
  const rect = modelCanvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  renderer.setSize(rect.width, rect.height, false);
  camera.aspect = rect.width / rect.height;
  camera.updateProjectionMatrix();
}

function animateModel() {
  orbit.update();
  const part = selectedPart();
  if (part) selectionBox.setFromObject(part.mesh);
  renderer.render(scene, camera);
  requestAnimationFrame(animateModel);
}

function resetCamera() {
  camera.position.set(110, 92, 120);
  orbit.target.set(0, 10, 0);
  orbit.update();
}

modelCanvas.addEventListener("pointerdown", (event) => {
  const rect = modelCanvas.getBoundingClientRect();
  pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
  pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
  raycaster.setFromCamera(pointer, camera);
  const hit = raycaster.intersectObjects(parts.map((part) => part.mesh), false)[0];
  if (hit) {
    orbit.autoRotate = false;
    selectPart(hit.object.userData.partId);
  }
});

$$("[data-template]").forEach((button) => {
  button.addEventListener("click", () => loadTemplate(button.dataset.template));
});

$$("[data-primitive]").forEach((button) => {
  button.addEventListener("click", () => {
    orbit.autoRotate = false;
    const offset = parts.length * 7;
    if (button.dataset.primitive === "box") boxPart("Box part", 32, 8, 24, offset, 0);
    if (button.dataset.primitive === "cylinder") cylinderPart("Cylinder part", 12, 12, offset, 0);
    if (button.dataset.primitive === "cone") conePart("Cone part", 12, 24, offset, 0);
    if (button.dataset.primitive === "ring") ringPart("Ring part", 13, 2.5, offset, 0);
    if (button.dataset.primitive === "plate") platePart("Hole plate", 54, 4, 34, offset, 0);
    if (button.dataset.primitive === "label") labelBars(offset, 0);
    recordEvidence(`Print studio added ${button.dataset.primitive} primitive.`);
  });
});

["partWidth", "partHeight", "partDepth"].forEach((id) => {
  $(`#${id}`).addEventListener("input", updateSelectedDimensions);
});

$$("[data-nudge]").forEach((button) => {
  button.addEventListener("click", () => {
    const part = selectedPart();
    if (!part) return;
    const [axis, amount] = button.dataset.nudge.split(":");
    part.mesh.position[axis] += Number(amount);
    selectionBox.setFromObject(part.mesh);
    updateModelStats();
  });
});

$$("[data-color]").forEach((button) => {
  button.addEventListener("click", () => {
    activeColor = button.dataset.color;
    $$(".swatch").forEach((swatch) => swatch.classList.toggle("is-active", swatch === button));
    const part = selectedPart();
    if (part) {
      part.color = activeColor;
      part.mesh.material = materials[activeColor];
      renderParts();
    }
  });
});

$("#partsList").addEventListener("click", (event) => {
  const item = event.target.closest("[data-part]");
  if (item) selectPart(item.dataset.part);
});

$("#deletePart").addEventListener("click", () => {
  const part = selectedPart();
  if (!part) return;
  modelGroup.remove(part.mesh);
  part.mesh.geometry.dispose();
  parts = parts.filter((item) => item.id !== part.id);
  selectPart(parts[0]?.id ?? null);
  renderParts();
  updateModelStats();
});

$("#clearModel").addEventListener("click", clearModelParts);
$("#resetCamera").addEventListener("click", resetCamera);
$("#exportStl").addEventListener("click", exportStl);
$("#export3mf").addEventListener("click", export3mf);
$("#exportManifest").addEventListener("click", () => {
  downloadText("lockforge-model-manifest.json", JSON.stringify(modelManifest(), null, 2), "application/json");
  recordEvidence("Printable model manifest exported.");
});

window.addEventListener("resize", resizeModelRenderer);

function collectTriangles() {
  modelGroup.updateWorldMatrix(true, true);
  const triangles = [];
  const normal = new THREE.Vector3();
  const edge1 = new THREE.Vector3();
  const edge2 = new THREE.Vector3();
  const vertices = [new THREE.Vector3(), new THREE.Vector3(), new THREE.Vector3()];

  for (const part of parts) {
    const geometry = part.mesh.geometry.toNonIndexed();
    const position = geometry.getAttribute("position");
    part.mesh.updateWorldMatrix(true, false);

    for (let i = 0; i < position.count; i += 3) {
      vertices[0].fromBufferAttribute(position, i).applyMatrix4(part.mesh.matrixWorld);
      vertices[1].fromBufferAttribute(position, i + 1).applyMatrix4(part.mesh.matrixWorld);
      vertices[2].fromBufferAttribute(position, i + 2).applyMatrix4(part.mesh.matrixWorld);
      edge1.subVectors(vertices[1], vertices[0]);
      edge2.subVectors(vertices[2], vertices[0]);
      normal.crossVectors(edge1, edge2).normalize();
      triangles.push({
        normal: normal.clone(),
        vertices: vertices.map((vertex) => vertex.clone()),
      });
    }
    geometry.dispose();
  }
  return triangles;
}

function exportStl() {
  const triangles = collectTriangles();
  if (!triangles.length) return;
  const lines = ["solid lockforge_model"];
  triangles.forEach((triangle) => {
    lines.push(`  facet normal ${formatNumber(triangle.normal.x)} ${formatNumber(triangle.normal.y)} ${formatNumber(triangle.normal.z)}`);
    lines.push("    outer loop");
    triangle.vertices.forEach((vertex) => {
      lines.push(`      vertex ${formatNumber(vertex.x)} ${formatNumber(vertex.y)} ${formatNumber(vertex.z)}`);
    });
    lines.push("    endloop");
    lines.push("  endfacet");
  });
  lines.push("endsolid lockforge_model");
  downloadText("lockforge-model.stl", lines.join("\n"), "model/stl");
  recordEvidence("Printable STL exported from model studio.");
}

function export3mf() {
  const triangles = collectTriangles();
  if (!triangles.length) return;
  const vertices = [];
  const triangleXml = [];
  triangles.forEach((triangle) => {
    const ids = triangle.vertices.map((vertex) => {
      vertices.push(vertex);
      return vertices.length - 1;
    });
    triangleXml.push(`<triangle v1="${ids[0]}" v2="${ids[1]}" v3="${ids[2]}"/>`);
  });

  const vertexXml = vertices
    .map((vertex) => `<vertex x="${formatNumber(vertex.x)}" y="${formatNumber(vertex.y)}" z="${formatNumber(vertex.z)}"/>`)
    .join("");

  const modelXml = `<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
  <metadata name="Title">Lockforge printable security model</metadata>
  <resources>
    <object id="1" type="model">
      <mesh>
        <vertices>${vertexXml}</vertices>
        <triangles>${triangleXml.join("")}</triangles>
      </mesh>
    </object>
  </resources>
  <build>
    <item objectid="1"/>
  </build>
</model>`;

  const zip = createZip([
    {
      name: "[Content_Types].xml",
      content: `<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
</Types>`,
    },
    {
      name: "_rels/.rels",
      content: `<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>
</Relationships>`,
    },
    { name: "3D/3dmodel.model", content: modelXml },
  ]);

  downloadBlob("lockforge-model.3mf", new Blob([zip], { type: "model/3mf" }));
  recordEvidence("Printable 3MF exported from model studio.");
}

function formatNumber(value) {
  return Number.parseFloat(value.toFixed(4));
}

function createZip(files) {
  const encoder = new TextEncoder();
  const chunks = [];
  const centralChunks = [];
  let offset = 0;
  const now = new Date();
  const dosTime =
    (now.getHours() << 11) |
    (now.getMinutes() << 5) |
    Math.floor(now.getSeconds() / 2);
  const dosDate =
    ((now.getFullYear() - 1980) << 9) |
    ((now.getMonth() + 1) << 5) |
    now.getDate();

  files.forEach((file) => {
    const nameBytes = encoder.encode(file.name);
    const data = typeof file.content === "string" ? encoder.encode(file.content) : file.content;
    const crc = crc32(data);

    const local = new Uint8Array(30 + nameBytes.length);
    const localView = new DataView(local.buffer);
    localView.setUint32(0, 0x04034b50, true);
    localView.setUint16(4, 20, true);
    localView.setUint16(6, 0, true);
    localView.setUint16(8, 0, true);
    localView.setUint16(10, dosTime, true);
    localView.setUint16(12, dosDate, true);
    localView.setUint32(14, crc, true);
    localView.setUint32(18, data.length, true);
    localView.setUint32(22, data.length, true);
    localView.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);

    chunks.push(local, data);

    const central = new Uint8Array(46 + nameBytes.length);
    const centralView = new DataView(central.buffer);
    centralView.setUint32(0, 0x02014b50, true);
    centralView.setUint16(4, 20, true);
    centralView.setUint16(6, 20, true);
    centralView.setUint16(8, 0, true);
    centralView.setUint16(10, 0, true);
    centralView.setUint16(12, dosTime, true);
    centralView.setUint16(14, dosDate, true);
    centralView.setUint32(16, crc, true);
    centralView.setUint32(20, data.length, true);
    centralView.setUint32(24, data.length, true);
    centralView.setUint16(28, nameBytes.length, true);
    centralView.setUint32(42, offset, true);
    central.set(nameBytes, 46);
    centralChunks.push(central);

    offset += local.length + data.length;
  });

  const centralStart = offset;
  const centralSize = centralChunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const end = new Uint8Array(22);
  const endView = new DataView(end.buffer);
  endView.setUint32(0, 0x06054b50, true);
  endView.setUint16(8, files.length, true);
  endView.setUint16(10, files.length, true);
  endView.setUint32(12, centralSize, true);
  endView.setUint32(16, centralStart, true);

  return concatUint8Arrays([...chunks, ...centralChunks, end]);
}

function concatUint8Arrays(arrays) {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const output = new Uint8Array(total);
  let offset = 0;
  arrays.forEach((array) => {
    output.set(array, offset);
    offset += array.length;
  });
  return output;
}

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(data) {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i += 1) {
    crc = crcTable[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

loadTemplate("sensor");
resizeModelRenderer();
animateModel();

if (location.hash) {
  const requested = location.hash.slice(1);
  if ($(`#${requested}`)) setActiveView(requested);
}
