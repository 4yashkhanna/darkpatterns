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

let activePoll = null;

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

  const steps = audit.steps || [];
  const findings = audit.findings || [];

  // Map findings to the step they were observed on. Mobile-pass findings have
  // their own screenshots (not in the desktop timeline), so they get their own
  // group cards. Anything left unmatched falls back to the flat list on top.
  const mobileFindings = findings.filter(f => f.detect === "ai-vision-mobile");
  const desktopFindings = findings.filter(f => f.detect !== "ai-vision-mobile");
  const stepIndexes = new Set(steps.map(step => step.index));
  const orphanFindings = desktopFindings.filter(f => !stepIndexes.has(f.step));
  const findingsByStep = new Map();
  for (const finding of desktopFindings) {
    if (!stepIndexes.has(finding.step)) continue;
    if (!findingsByStep.has(finding.step)) findingsByStep.set(finding.step, []);
    findingsByStep.get(finding.step).push(finding);
  }

  findingsEl.innerHTML = orphanFindings.map(renderFinding).join("");
  timelineEl.innerHTML =
    steps.map(step => renderStep(step, findingsByStep.get(step.index) || [])).join("") +
    renderMobileGroups(mobileFindings);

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

function renderStep(step, findings = []) {
  return `
    <article class="step-card">
      <div class="step-media">
        <img src="${step.screenshot}" alt="Screenshot for step ${step.index}">
      </div>
      <div class="step-body">
        <div class="step-index">Step ${step.index}${renderStepBadge(findings)}</div>
        <h3>${escapeHtml(step.title)}</h3>
        <p>${escapeHtml(step.action)}</p>
        ${step.blocker ? `<div class="step-blocker">${escapeHtml(step.blocker)}</div>` : ""}
        <a href="${escapeHtml(step.screenshot)}" target="_blank" rel="noreferrer">Open screenshot</a>
        ${renderStepFindings(findings)}
      </div>
    </article>
  `;
}

function renderStepBadge(findings) {
  if (!findings.length) return `<span class="step-badge clean">No findings</span>`;
  const worst = ["critical", "high", "medium", "low"].find(level => findings.some(f => f.severity === level)) || "low";
  return `<span class="step-badge ${worst}">${findings.length} finding${findings.length === 1 ? "" : "s"}</span>`;
}

function renderStepFindings(findings) {
  if (!findings.length) return "";
  return `<div class="step-findings">${findings.map(renderFinding).join("")}</div>`;
}

function renderMobileGroups(findings) {
  if (!findings.length) return "";
  const byScreenshot = new Map();
  for (const finding of findings) {
    const key = finding.screenshot || "mobile";
    if (!byScreenshot.has(key)) byScreenshot.set(key, []);
    byScreenshot.get(key).push(finding);
  }
  return Array.from(byScreenshot.entries()).map(([screenshot, group], index) => `
    <article class="step-card mobile">
      <div class="step-media">
        <img src="${escapeHtml(screenshot)}" alt="Mobile screenshot ${index + 1}">
      </div>
      <div class="step-body">
        <div class="step-index">Mobile viewport${renderStepBadge(group)}</div>
        <h3>Mobile pass (390×844)</h3>
        <p>Mobile-specific findings from the Gemini viewport analysis.</p>
        <a href="${escapeHtml(screenshot)}" target="_blank" rel="noreferrer">Open screenshot</a>
        ${renderStepFindings(group)}
      </div>
    </article>
  `).join("");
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
