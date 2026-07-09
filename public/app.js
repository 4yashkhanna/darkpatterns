const form = document.querySelector("#audit-form");
const statusEl = document.querySelector("#status");
const summaryEl = document.querySelector("#summary");
const findingsEl = document.querySelector("#findings");
const timelineEl = document.querySelector("#timeline");
const stepsCountEl = document.querySelector("#steps-count");
const findingsCountEl = document.querySelector("#findings-count");
const riskLabelEl = document.querySelector("#risk-label");
const ethicsScoreEl = document.querySelector("#ethics-score");
const consentScoreEl = document.querySelector("#consent-score");
const symmetryScoreEl = document.querySelector("#symmetry-score");
const manipulationScoreEl = document.querySelector("#manipulation-score");
const regulationRisksEl = document.querySelector("#regulation-risks");
const journeyCardEl = document.querySelector("#journey-card");
const visionCardEl = document.querySelector("#vision-card");
const viewportTabsEl = document.querySelector("#viewport-tabs");

let activePoll = null;
let viewMode = "desktop";
let lastAudit = null;

viewportTabsEl.addEventListener("click", event => {
  const tab = event.target.closest(".viewport-tab");
  if (!tab || tab.dataset.view === viewMode) return;
  viewMode = tab.dataset.view;
  viewportTabsEl.querySelectorAll(".viewport-tab").forEach(btn => btn.classList.toggle("active", btn === tab));
  if (lastAudit) renderTimeline(lastAudit);
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  const button = form.querySelector("button");
  const payload = {
    url: form.url.value,
    task: form.task.value
  };

  button.disabled = true;
  button.querySelector("span").textContent = "Starting...";
  renderLoading("Creating audit job.");

  try {
    const response = await fetch(`${window.BACKEND_URL || ""}/api/audits`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload)
    });
    const audit = await response.json();
    if (!response.ok) throw new Error(audit.error || "Unable to start audit.");
    pollAudit(audit.id);
  } catch (error) {
    renderError(error.message);
  } finally {
    button.disabled = false;
    button.querySelector("span").textContent = "Run audit";
  }
});

function pollAudit(id) {
  clearInterval(activePoll);
  activePoll = setInterval(async () => {
    const response = await fetch(`${window.BACKEND_URL || ""}/api/audits/${id}`);
    const audit = await response.json();
    renderAudit(audit);
    if (["complete", "failed"].includes(audit.status)) clearInterval(activePoll);
  }, 1400);
}

function renderLoading(message) {
  statusEl.textContent = message;
  summaryEl.className = "summary empty-state";
  summaryEl.textContent = "The browser agent is preparing the journey.";
  findingsEl.innerHTML = "";
  timelineEl.innerHTML = "";
  viewportTabsEl.hidden = true;
  lastAudit = null;
  stepsCountEl.textContent = "0";
  findingsCountEl.textContent = "0";
  riskLabelEl.textContent = "Running";
  renderScores();
  renderIntegrity();
}

function renderError(message) {
  statusEl.textContent = "Audit could not start.";
  summaryEl.className = "summary error";
  summaryEl.textContent = message;
  riskLabelEl.textContent = "Error";
}

function renderAudit(audit) {
  statusEl.textContent = statusText(audit);
  stepsCountEl.textContent = audit.steps?.length || 0;
  findingsCountEl.textContent = audit.findings?.length || 0;
  riskLabelEl.textContent = riskLabel(audit.findings || []);
  renderScores(audit.scores);
  renderIntegrity(audit);

  if (audit.summary) {
    summaryEl.className = "summary";
    summaryEl.textContent = audit.summary;
  } else {
    summaryEl.className = "summary empty-state";
    summaryEl.textContent = audit.errors?.[0] || "Capturing screenshots and scanning the journey.";
  }

  lastAudit = audit;
  renderTimeline(audit);

  if (audit.errors?.length) {
    summaryEl.insertAdjacentHTML("beforeend", `<div class="note">${escapeHtml(audit.errors.join(" "))}</div>`);
  }
}

function renderFinding(finding) {
  return `
    <article class="finding ${finding.severity}">
      <div class="finding-topline">
        <span>${escapeHtml(finding.severity)}</span>
        <strong>${escapeHtml(finding.ruleId || "")} ${escapeHtml(finding.type)}</strong>
      </div>
      <div class="finding-tags">
        <span>${escapeHtml(formatKebab(finding.category))}</span>
        <span>${escapeHtml(formatKebab(finding.principle))}</span>
        ${(finding.regulation || []).map(tag => `<span>${escapeHtml(tag)}</span>`).join("")}
      </div>
      <p>${escapeHtml(finding.why)}</p>
      <dl>
        <div><dt>Evidence</dt><dd>${escapeHtml(finding.evidence)}</dd></div>
        ${(finding.details || []).length ? `<div><dt>Details</dt><dd>${finding.details.map(escapeHtml).join("<br>")}</dd></div>` : ""}
        <div><dt>Recommendation</dt><dd>${escapeHtml(finding.recommendation)}</dd></div>
      </dl>
    </article>
  `;
}

function renderTimeline(audit) {
  const steps = audit.steps || [];
  const findings = audit.findings || [];

  viewportTabsEl.hidden = steps.length === 0;

  // Findings are mapped to the step they were observed on, split by viewport:
  // the Desktop tab shows heuristic + desktop-vision findings, the Mobile tab
  // shows the mobile replay screenshots with mobile-only findings. Anything
  // that references a step not in the timeline falls back to the flat list.
  const stepIndexes = new Set(steps.map(step => step.index));
  const orphanFindings = findings.filter(f => !stepIndexes.has(f.step));
  const wantMobile = viewMode === "mobile";
  const findingsByStep = new Map();
  for (const finding of findings) {
    if (!stepIndexes.has(finding.step)) continue;
    if ((finding.detect === "ai-vision-mobile") !== wantMobile) continue;
    if (!findingsByStep.has(finding.step)) findingsByStep.set(finding.step, []);
    findingsByStep.get(finding.step).push(finding);
  }

  findingsEl.innerHTML = orphanFindings.map(renderFinding).join("");
  timelineEl.innerHTML = steps.map(step => renderStep(step, findingsByStep.get(step.index) || [], audit)).join("");
}

function renderStep(step, findings = [], audit = {}) {
  const mobile = viewMode === "mobile";
  const screenshot = mobile ? step.mobileScreenshot : step.screenshot;
  const media = screenshot
    ? `<img src="${escapeHtml(screenshot)}" alt="${mobile ? "Mobile" : "Desktop"} screenshot for step ${step.index}">`
    : `<div class="step-media-empty">${escapeHtml(mobileEmptyNote(audit))}</div>`;
  return `
    <article class="step-card${mobile ? " mobile" : ""}">
      <div class="step-media">
        ${media}
      </div>
      <div class="step-body">
        <div class="step-index">Step ${step.index}${mobile ? " · Mobile 390×844" : ""}${renderStepBadge(findings, mobile)}</div>
        <h3>${escapeHtml(step.title)}</h3>
        <p>${escapeHtml(step.action)}</p>
        ${step.blocker ? `<div class="step-blocker">${escapeHtml(step.blocker)}</div>` : ""}
        ${screenshot ? `<a href="${escapeHtml(screenshot)}" target="_blank" rel="noreferrer">Open screenshot</a>` : ""}
        ${renderStepFindings(findings)}
      </div>
    </article>
  `;
}

function mobileEmptyNote(audit) {
  const mobile = audit.mobile || {};
  if (mobile.enabled === false) return mobile.note || "Set GEMINI_API_KEY to enable the mobile viewport pass.";
  if (["queued", undefined].includes(mobile.status) || audit.status === "running") return "Mobile capture runs after the desktop journey finishes.";
  return "No mobile capture was possible for this step.";
}

function renderStepBadge(findings, mobile = false) {
  if (!findings.length) return `<span class="step-badge clean">No ${mobile ? "mobile " : ""}findings</span>`;
  const worst = ["critical", "high", "medium", "low"].find(level => findings.some(f => f.severity === level)) || "low";
  return `<span class="step-badge ${worst}">${findings.length} finding${findings.length === 1 ? "" : "s"}</span>`;
}

function renderStepFindings(findings) {
  if (!findings.length) return "";
  return `<div class="step-findings">${findings.map(renderFinding).join("")}</div>`;
}

function statusText(audit) {
  if (audit.status === "complete") return "Audit complete.";
  if (audit.status === "failed") return "Audit failed.";
  if (audit.status === "running") return "Browser journey in progress.";
  return "Audit queued.";
}

function riskLabel(findings) {
  if (findings.some(item => item.severity === "critical")) return "Critical";
  if (findings.some(item => item.severity === "high")) return "High";
  if (findings.some(item => item.severity === "medium")) return "Medium";
  if (findings.length) return "Low";
  return "Idle";
}

function renderScores(scores = {}) {
  ethicsScoreEl.textContent = scores.ethicsScore ?? 100;
  consentScoreEl.textContent = scores.consentIntegrity ?? 100;
  symmetryScoreEl.textContent = scores.choiceSymmetry ?? 100;
  manipulationScoreEl.textContent = scores.manipulationIndex ?? 0;
  regulationRisksEl.textContent = scores.regulatoryRisks?.length ? scores.regulatoryRisks.join(", ") : "None";
}

function renderIntegrity(audit = {}) {
  const journey = audit.journey || {};
  const blockers = journey.blockers || [];
  const status = journey.status || "not started";
  journeyCardEl.className = `integrity-card ${status}`;
  journeyCardEl.innerHTML = `
    <strong>Journey integrity</strong>
    <span>${escapeHtml(formatKebab(status))}${journey.completionConfidence ? ` · confidence: ${escapeHtml(journey.completionConfidence)}` : ""}</span>
    ${blockers.length ? `<p>${escapeHtml(blockers[0].message)}</p><small>${escapeHtml(blockers[0].requestedAction || "")}</small>` : ""}
  `;

  const vision = audit.vision || {};
  const enabled = vision.enabled ? "enabled" : "disabled";
  visionCardEl.className = `integrity-card ${enabled}`;
  visionCardEl.innerHTML = `
    <strong>AI visual model</strong>
    <span>${vision.enabled ? `${escapeHtml(vision.model)} · ${escapeHtml(vision.status || "queued")}` : "Disabled"}</span>
    <p>${escapeHtml(vision.note || audit.analysisModel || "Set GEMINI_API_KEY to enable AI screenshot analysis.")}</p>
  `;
}

function formatKebab(value) {
  return String(value || "").replace(/-/g, " ");
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;"
  }[char]));
}
