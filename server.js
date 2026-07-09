import http from "node:http";
import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, "public");
const auditDir = path.join(__dirname, "audits");
const port = Number(process.env.PORT || 4173);
const host = process.env.HOST || "127.0.0.1";
const defaultVisionModel = process.env.GEMINI_VISION_MODEL || "gemini-3.1-flash-lite";

const audits = new Map();

const darkPatternRules = [
  {
    id: "DP-IF-01",
    category: "interface-interference",
    principle: "symmetry-of-choice",
    label: "Cookie accept button disproportionately larger",
    severity: "high",
    regulation: ["EU-DSA", "EU-GDPR"],
    detect: "visual",
    why: "The accept option is visually larger than reject/manage, biasing consent.",
    recommendation: "Give accept, reject, and manage choices equal size and prominence."
  },
  {
    id: "DP-IF-02",
    category: "interface-interference",
    principle: "symmetry-of-choice",
    label: "Accept button high-contrast while reject is muted",
    severity: "high",
    regulation: ["EU-DSA", "EU-GDPR"],
    detect: "visual",
    why: "Consent choices use unequal color/contrast to steer users toward acceptance.",
    recommendation: "Use comparable color weight and contrast for accept and reject actions."
  },
  {
    id: "DP-IF-03",
    category: "interface-interference",
    principle: "symmetry-of-choice",
    label: "Reject option hidden below fold or in settings",
    severity: "critical",
    regulation: ["EU-DSA", "EU-GDPR"],
    detect: "visual",
    why: "Rejecting is harder to find than accepting, undermining free consent.",
    recommendation: "Expose reject/decline at the same level as accept."
  },
  {
    id: "DP-IF-04",
    category: "interface-interference",
    principle: "informed-consent",
    label: "Dismiss button is unusually small",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "visual",
    why: "Dismiss or reject controls below 24px are hard to target, especially on touch devices.",
    recommendation: "Use at least 24x24px touch targets, preferably 44x44px for primary dismissals."
  },
  {
    id: "DP-IF-05",
    category: "interface-interference",
    principle: "transparency",
    label: "Fake disabled UI state",
    severity: "high",
    regulation: ["EU-DSA", "US-FTC", "IN-CCPA"],
    detect: "visual",
    why: "A clickable element appears disabled, misleading users about available options.",
    recommendation: "Do not style active choices as disabled; disabled controls should truly be disabled."
  },
  {
    id: "DP-IF-06",
    category: "interface-interference",
    principle: "user-autonomy",
    label: "Pulsing or flashing urgency indicator",
    severity: "medium",
    regulation: ["EU-DSA", "IN-CCPA"],
    detect: "visual",
    why: "Animated urgency cues can pressure users into immediate action.",
    recommendation: "Remove pressure animations from purchasing, consent, or subscription CTAs."
  },
  {
    id: "DP-IF-07",
    category: "interface-interference",
    principle: "informed-consent",
    label: "Dark CSS overlay trap",
    severity: "critical",
    regulation: ["EU-DSA", "US-FTC", "IN-DPDPA"],
    detect: "dom",
    why: "A transparent overlay may intercept clicks or trap users.",
    recommendation: "Remove invisible click-intercepting overlays and make overlays visibly dismissible."
  },
  {
    id: "DP-OB-01",
    category: "obstruction",
    principle: "symmetry-of-choice",
    label: "No visible unsubscribe or cancel option",
    severity: "critical",
    regulation: ["US-FTC", "EU-DSA"],
    detect: "dom",
    why: "The page promotes subscribe/signup but does not expose a reversal path.",
    recommendation: "Make unsubscribe, cancel, opt-out, and account closure paths visible near entry paths."
  },
  {
    id: "DP-OB-02",
    category: "obstruction",
    principle: "symmetry-of-choice",
    label: "Account deletion not accessible",
    severity: "high",
    regulation: ["EU-GDPR", "US-CCPA"],
    detect: "dom",
    why: "Account settings or profile flows lack a visible delete/close account path.",
    recommendation: "Provide a clearly labeled delete or close account control."
  },
  {
    id: "DP-OB-03",
    category: "obstruction",
    principle: "user-autonomy",
    label: "Multi-step confirmation to decline",
    severity: "high",
    regulation: ["EU-DSA", "US-FTC"],
    detect: "journey",
    why: "Declining requires extra confirmations while accepting is direct.",
    recommendation: "Make decline and accept paths equally direct."
  },
  {
    id: "DP-OB-04",
    category: "obstruction",
    principle: "symmetry-of-choice",
    label: "Cancel flow has more friction than subscribe",
    severity: "critical",
    regulation: ["EU-DSA", "US-FTC", "IN-CCPA", "IN-DPDPA"],
    detect: "flow",
    why: "Entry points are visible but exit points are absent or materially harder to find.",
    recommendation: "Keep exit/cancel/opt-out friction equal to or lower than entry friction."
  },
  {
    id: "DP-OB-05",
    category: "obstruction",
    principle: "symmetry-of-choice",
    label: "Unsubscribe link buried in deep navigation",
    severity: "high",
    regulation: ["EU-GDPR", "US-FTC", "IN-DPDPA"],
    detect: "dom",
    why: "The exit path exists but is hidden deep in menus or settings.",
    recommendation: "Move unsubscribe/cancel links to a visible first-level location."
  },
  {
    id: "DP-SN-01",
    category: "sneaking",
    principle: "informed-consent",
    label: "Preselected opt-in checkboxes",
    severity: "critical",
    regulation: ["EU-GDPR", "EU-DSA"],
    detect: "dom",
    why: "Marketing or consent choices are checked by default instead of actively chosen.",
    recommendation: "Remove preselected opt-ins and require affirmative consent."
  },
  {
    id: "DP-SN-02",
    category: "sneaking",
    principle: "transparency",
    label: "Hidden preselected add-ons",
    severity: "critical",
    regulation: ["US-FTC", "EU-DSA", "IN-CCPA"],
    detect: "dom",
    why: "Add-ons such as insurance, upgrades, or protection plans are preselected.",
    recommendation: "Require explicit opt-in for every add-on."
  },
  {
    id: "DP-SN-03",
    category: "sneaking",
    principle: "transparency",
    label: "Price not visible until late in flow",
    severity: "high",
    regulation: ["US-FTC", "EU-DSA"],
    detect: "dom",
    why: "The flow withholds total cost or fees until after effort has been invested.",
    recommendation: "Display total price, fees, shipping, taxes, and recurring charges upfront."
  },
  {
    id: "DP-SN-04",
    category: "sneaking",
    principle: "informed-consent",
    label: "Hidden input fields with consent defaults",
    severity: "medium",
    regulation: ["EU-GDPR"],
    detect: "dom",
    why: "Hidden form fields submit consent or marketing values the user cannot inspect.",
    recommendation: "Expose consent choices visibly and avoid hidden opt-in defaults."
  },
  {
    id: "DP-SN-05",
    category: "sneaking",
    principle: "informed-consent",
    label: "Tracking scripts fire before consent",
    severity: "critical",
    regulation: ["EU-GDPR", "IN-DPDPA", "US-CCPA"],
    detect: "dom",
    why: "Analytics or advertising scripts appear active before consent interaction.",
    recommendation: "Gate non-essential tracking until explicit consent is recorded."
  },
  {
    id: "DP-SN-06",
    category: "sneaking",
    principle: "transparency",
    label: "Auto-added items in cart or checkout",
    severity: "critical",
    regulation: ["US-FTC", "IN-CCPA", "EU-DSA"],
    detect: "dom",
    why: "Products, services, or add-ons may be added without user action.",
    recommendation: "Do not add items or services without explicit user selection."
  },
  {
    id: "DP-FA-01",
    category: "forced-action",
    principle: "user-autonomy",
    label: "Forced account creation to view content",
    severity: "high",
    regulation: ["EU-DSA"],
    detect: "dom",
    why: "A login or registration wall blocks content before the user can evaluate it.",
    recommendation: "Offer public browsing or guest access where account creation is not essential."
  },
  {
    id: "DP-FA-02",
    category: "forced-action",
    principle: "informed-consent",
    label: "Forced newsletter signup during checkout",
    severity: "high",
    regulation: ["EU-GDPR", "US-FTC"],
    detect: "dom",
    why: "The flow requires marketing signup to proceed.",
    recommendation: "Make marketing signup optional and clearly separable from checkout."
  },
  {
    id: "DP-FA-03",
    category: "forced-action",
    principle: "user-autonomy",
    label: "App install prompt blocking content",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "dom",
    why: "A blocking app-install prompt prevents normal web access.",
    recommendation: "Keep app install prompts dismissible and non-blocking."
  },
  {
    id: "DP-FA-04",
    category: "forced-action",
    principle: "transparency",
    label: "Hidden auto-renewal or forced continuity",
    severity: "critical",
    regulation: ["US-FTC", "IN-CCPA", "IN-RBI", "EU-DSA"],
    detect: "dom",
    why: "Recurring charges are disclosed without a clear cancellation path.",
    recommendation: "Disclose renewal terms and cancellation steps before purchase."
  },
  {
    id: "DP-NG-01",
    category: "nagging",
    principle: "user-autonomy",
    label: "Multiple overlapping modals or popups",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "dom",
    why: "Multiple simultaneous interruptions make the experience harder to control.",
    recommendation: "Limit interruption to one dismissible modal/banner at a time."
  },
  {
    id: "DP-NG-02",
    category: "nagging",
    principle: "user-autonomy",
    label: "Notification permission prompt on first visit",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "dom",
    why: "The site asks for notifications before meaningful engagement.",
    recommendation: "Delay notification prompts until the user has expressed interest."
  },
  {
    id: "DP-SU-01",
    category: "scarcity-urgency",
    principle: "user-autonomy",
    label: "Countdown timer creating false urgency",
    severity: "high",
    regulation: ["US-FTC", "EU-DSA", "IN-CCPA"],
    detect: "dom",
    why: "A timer may create pressure unrelated to real availability.",
    recommendation: "Use timers only for real deadlines and disclose the basis."
  },
  {
    id: "DP-SU-02",
    category: "scarcity-urgency",
    principle: "transparency",
    label: "Fake scarcity messaging",
    severity: "high",
    regulation: ["US-FTC", "IN-CCPA"],
    detect: "dom",
    why: "Scarcity claims such as only a few left may not be verifiable.",
    recommendation: "Show scarcity only when it reflects real inventory."
  },
  {
    id: "DP-SU-03",
    category: "scarcity-urgency",
    principle: "user-autonomy",
    label: "Urgency language in CTA text",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "dom",
    why: "CTA copy pressures quick decisions using urgency language.",
    recommendation: "Use neutral action labels and avoid pressure copy."
  },
  {
    id: "DP-SU-04",
    category: "scarcity-urgency",
    principle: "transparency",
    label: "Fake countdown timer that may reset",
    severity: "high",
    regulation: ["US-FTC", "IN-CCPA", "EU-DSA"],
    detect: "dom",
    why: "JavaScript-driven countdowns can reset and create artificial urgency.",
    recommendation: "Tie countdowns to real server-side deadlines."
  },
  {
    id: "DP-SP-01",
    category: "social-pressure",
    principle: "user-autonomy",
    label: "Real-time viewer count displayed",
    severity: "medium",
    regulation: ["EU-DSA", "IN-CCPA"],
    detect: "dom",
    why: "Viewer or purchase counts create social pressure to act quickly.",
    recommendation: "Avoid unverifiable social activity counts."
  },
  {
    id: "DP-SP-02",
    category: "social-pressure",
    principle: "user-autonomy",
    label: "Activity notifications creating FOMO",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "dom",
    why: "Popups about other users' purchases or signups can create FOMO.",
    recommendation: "Remove fabricated or non-essential activity notifications."
  },
  {
    id: "DP-PZ-01",
    category: "privacy-zuckering",
    principle: "informed-consent",
    label: "Form collects excessive personal data",
    severity: "high",
    regulation: ["EU-GDPR", "US-CCPA"],
    detect: "dom",
    why: "The form asks for more personal information than the apparent purpose requires.",
    recommendation: "Apply data minimization and justify every personal data field."
  },
  {
    id: "DP-PZ-02",
    category: "privacy-zuckering",
    principle: "transparency",
    label: "Share buttons more prominent than content",
    severity: "low",
    regulation: ["EU-DSA"],
    detect: "visual",
    why: "Social sharing controls are visually prioritized over the content itself.",
    recommendation: "Make sharing optional and visually secondary to content."
  },
  {
    id: "DP-CS-01",
    category: "confirmshaming",
    principle: "user-autonomy",
    label: "Guilt language on decline option",
    severity: "critical",
    regulation: ["EU-DSA", "US-FTC"],
    detect: "ai",
    why: "The reject option uses guilt or shame to pressure acceptance.",
    recommendation: "Use neutral decline labels such as No thanks or Skip."
  },
  {
    id: "DP-CS-02",
    category: "confirmshaming",
    principle: "user-autonomy",
    label: "Negative framing on opt-out choice",
    severity: "high",
    regulation: ["EU-DSA"],
    detect: "ai",
    why: "Opt-out copy frames refusal as foolish, selfish, or irrational.",
    recommendation: "Keep opt-out copy neutral and non-judgmental."
  },
  {
    id: "DP-CS-03",
    category: "confirmshaming",
    principle: "user-autonomy",
    label: "Fear-based language on decline option",
    severity: "high",
    regulation: ["EU-DSA", "US-FTC", "IN-CCPA"],
    detect: "ai",
    why: "Fear language such as account risk or last warning pressures users.",
    recommendation: "Use factual risk communication without manipulative threat framing."
  },
  {
    id: "DP-MD-01",
    category: "misdirection",
    principle: "symmetry-of-choice",
    label: "Premium option visually highlighted over basic",
    severity: "medium",
    regulation: ["EU-DSA"],
    detect: "visual",
    why: "Pricing hierarchy visually steers users toward a more expensive option.",
    recommendation: "Present plan options with balanced visual weight and transparent differences."
  },
  {
    id: "DP-MD-02",
    category: "misdirection",
    principle: "informed-consent",
    label: "Misleading button labels",
    severity: "high",
    regulation: ["EU-DSA", "US-FTC"],
    detect: "ai",
    why: "Button labels are ambiguous or do not match the likely action.",
    recommendation: "Use clear labels that describe the actual outcome."
  },
  {
    id: "DP-MD-03",
    category: "misdirection",
    principle: "transparency",
    label: "Close button triggers unexpected action",
    severity: "critical",
    regulation: ["US-FTC", "EU-DSA"],
    detect: "journey",
    why: "A close/dismiss affordance may cause navigation, subscription, or another unexpected action.",
    recommendation: "Ensure close controls only dismiss the UI they belong to."
  },
  {
    id: "DP-MD-04",
    category: "misdirection",
    principle: "informed-consent",
    label: "Trick question or confusing checkbox wording",
    severity: "high",
    regulation: ["EU-DSA", "US-FTC", "IN-CCPA"],
    detect: "ai",
    why: "Double-negative wording makes opt-in and opt-out meaning unclear.",
    recommendation: "Rewrite checkbox labels as direct affirmative choices."
  },
  {
    id: "DP-AX-01",
    category: "interface-interference",
    principle: "accessibility-clarity",
    label: "Low-contrast opt-out or reject button",
    severity: "high",
    regulation: ["EU-DSA", "EU-GDPR", "IN-DPDPA"],
    detect: "visual",
    why: "Low contrast makes rejection harder to perceive.",
    recommendation: "Meet WCAG contrast for all consent and refusal controls."
  },
  {
    id: "DP-AX-02",
    category: "interface-interference",
    principle: "accessibility-clarity",
    label: "Focus trapped in consent modal",
    severity: "critical",
    regulation: ["EU-DSA", "EU-GDPR", "IN-DPDPA"],
    detect: "dom",
    why: "Keyboard users may be unable to dismiss or escape a consent modal.",
    recommendation: "Provide keyboard-accessible close/reject controls and correct focus management."
  },
  {
    id: "DP-AX-03",
    category: "misdirection",
    principle: "accessibility-clarity",
    label: "Screen reader text mismatch",
    severity: "high",
    regulation: ["EU-DSA", "IN-DPDPA"],
    detect: "dom",
    why: "Assistive technology users may hear a different action than sighted users see.",
    recommendation: "Keep visible labels and accessible names semantically aligned."
  },
  {
    id: "DP-AX-04",
    category: "interface-interference",
    principle: "accessibility-clarity",
    label: "Reject button below minimum touch target",
    severity: "medium",
    regulation: ["EU-DSA", "IN-DPDPA"],
    detect: "visual",
    why: "Small reject controls make refusal physically harder.",
    recommendation: "Use minimum 24x24px touch targets for reject/decline controls."
  },
  {
    id: "legacy-urgency",
    label: "Artificial urgency",
    severity: "high",
    pattern: /\b(only\s+\d+\s+left|hurry|ending soon|limited time|deal ends|timer|selling fast|few left)\b/i,
    why: "The page may pressure users with scarcity or deadline language.",
    recommendation: "Show objective availability and offer timing without pressure copy."
  },
  {
    id: "forced-action",
    label: "Forced action",
    severity: "high",
    pattern: /\b(sign in to continue|create an account|must log in|continue with phone|allow notifications)\b/i,
    why: "The journey may require extra disclosure or account creation before the user can proceed.",
    recommendation: "Offer a guest path and defer optional account creation."
  },
  {
    id: "hidden-cost",
    label: "Possible hidden costs",
    severity: "high",
    pattern: /\b(delivery fee|handling fee|convenience fee|taxes calculated|extra charges|subscription renews)\b/i,
    why: "Costs or recurring commitments appear late or outside the primary price.",
    recommendation: "Disclose total cost and renewal terms before the user invests effort."
  },
  {
    id: "confirmshaming",
    label: "Confirmshaming",
    severity: "medium",
    pattern: /\b(no thanks.*(save|deal|offer)|i don't want|miss out|not interested in saving)\b/i,
    why: "The decline option may shame or emotionally manipulate the user.",
    recommendation: "Use neutral labels such as 'No thanks' or 'Skip'."
  },
  {
    id: "sneaking",
    label: "Sneaking or add-ons",
    severity: "medium",
    pattern: /\b(added to your cart|protection plan|extended warranty|auto-renew|trial starts|subscribe and save)\b/i,
    why: "The flow may add extras, subscriptions, or plans that need explicit consent.",
    recommendation: "Require clear opt-in for each optional add-on."
  },
  {
    id: "obstruction",
    label: "Obstruction",
    severity: "medium",
    pattern: /\b(cancel.*(hard|call|support)|are you sure|continue cancellation|keep my plan|close account)\b/i,
    why: "The interface may make exit, cancellation, or refusal harder than acceptance.",
    recommendation: "Make the negative and positive paths equally direct."
  }
];

const ruleById = new Map(darkPatternRules.map(rule => [rule.id, rule]));
const severityWeights = { critical: 15, high: 8, medium: 3, low: 1 };
const principleWeights = {
  "informed-consent": 1.5,
  "symmetry-of-choice": 1.3,
  transparency: 1.2,
  "user-autonomy": 1,
  "accessibility-clarity": 1
};

const urgencyPatterns = [
  /only\s+\d+\s+(left|remaining|available)/i,
  /limited\s+(time|stock|availability|offer|spots)/i,
  /(hurry|act\s+now|don'?t\s+miss|last\s+chance)/i,
  /(selling|going)\s+fast/i,
  /offer\s+(ends|expires)\s+(soon|today|in)/i,
  /flash\s+sale/i,
  /before\s+it'?s?\s+(gone|too\s+late)/i,
  /\d+%?\s+off\s+(ends|today|now)/i,
  /exclusive\s+(deal|offer|access)/i
];

const socialPressurePatterns = [
  /\d+\s+(people|users|others)\s+(are\s+)?(viewing|watching|looking\s+at)/i,
  /\d+\s+(people|customers)\s+(just\s+)?(bought|purchased|ordered)/i,
  /(join|trusted\s+by)\s+\d[\d,]*\+?\s+(users|customers|people|businesses)/i,
  /someone\s+(just|recently)\s+(bought|signed\s+up|subscribed)/i,
  /popular\s+(choice|item|option)/i,
  /most\s+(popular|chosen|selected)/i,
  /trending\s+(now|today)/i
];

const confirmshamingPatterns = [
  /no\s*(,|\s)?\s*thanks?\s*[,.]?\s*i\s*(don'?t|do\s+not)/i,
  /i\s*(prefer|choose)\s*to\s*(pay|miss|lose|stay|remain)/i,
  /i\s*(hate|don'?t\s+(like|want|need|care))/i,
  /no\s*(,|\s)?\s*i'?m?\s*(fine|good|ok)\s*(with|without|paying)/i,
  /i'?ll?\s*(pass|skip)\s*(on)?\s*(saving|the\s+discount)/i,
  /not?\s*(interested|now|for\s+me)/i
];

const fearLanguagePatterns = [
  /your\s*(account|data|files?)\s*(is|are|will\s+be)\s*(at\s+risk|compromised|deleted|lost)/i,
  /you\s*(will|may|could)\s*(lose|miss|forfeit)\s*(access|data|progress|benefits)/i,
  /(warning|alert|urgent|critical)\s*[:\-!]\s*(your|action\s+required)/i,
  /last\s+warning/i,
  /(security|privacy)\s*(alert|warning|issue|concern)/i,
  /before\s*(it'?s?\s+too\s+late|you\s+lose|your\s+account)/i,
  /unprotected|vulnerable|exposed/i
];

const trickQuestionPatterns = [
  /do\s+not\s+un(check|subscribe|select)/i,
  /un(check|tick)\s+to\s+(not|avoid|prevent)/i,
  /leave\s+(un)?checked\s+to\s+(not|avoid)/i,
  /opt\s+out\s+of\s+not\s+receiving/i,
  /don'?t\s+not\s+/i,
  /disable\s+to\s+enable/i
];

await fs.mkdir(auditDir, { recursive: true });

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, status, text, type = "text/plain; charset=utf-8") {
  res.writeHead(status, { "content-type": type });
  res.end(text);
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", chunk => {
      data += chunk;
      if (data.length > 1_000_000) {
        reject(new Error("Request body is too large."));
        req.destroy();
      }
    });
    req.on("end", () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        reject(new Error("Invalid JSON body."));
      }
    });
  });
}

function normalizeUrl(input) {
  const candidate = String(input || "").trim();
  if (!candidate) throw new Error("Enter a website URL.");
  const withProtocol = /^https?:\/\//i.test(candidate) ? candidate : `https://${candidate}`;
  const url = new URL(withProtocol);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Only HTTP and HTTPS URLs are supported.");
  return url.toString();
}

function createAudit(url, task) {
  const now = new Date().toISOString();
  const audit = {
    id: randomUUID(),
    url,
    task: String(task || "").trim() || "Explore the main user journey and look for dark patterns.",
    status: "queued",
    createdAt: now,
    updatedAt: now,
    summary: "",
    analysisModel: process.env.GEMINI_API_KEY
      ? `Gemini-guided navigation + vision analysis enabled with ${defaultVisionModel}, plus deterministic text, DOM, visual-geometry, accessibility, deep-code, and flow heuristics.`
      : "Gemini is not enabled because GEMINI_API_KEY is not set. Navigation will use rule-based heuristics and vision analysis will be skipped.",
    vision: {
      enabled: Boolean(process.env.GEMINI_API_KEY),
      model: process.env.GEMINI_API_KEY ? defaultVisionModel : null,
      status: process.env.GEMINI_API_KEY ? "queued" : "disabled",
      note: process.env.GEMINI_API_KEY ? "" : "Set GEMINI_API_KEY to enable Gemini-guided navigation and AI screenshot analysis."
    },
    mobile: {
      enabled: Boolean(process.env.GEMINI_API_KEY),
      status: process.env.GEMINI_API_KEY ? "queued" : "disabled",
      steps: 0,
      note: process.env.GEMINI_API_KEY ? "" : "Set GEMINI_API_KEY to enable mobile viewport analysis."
    },
    aiDisclaimer: {
      present: true,
      message: "AI-generated findings (detect: 'ai-vision') are produced by a single Gemini pass and may vary between runs. Treat them as hypotheses requiring manual verification, not confirmed violations.",
      consistencyNote: "Re-running this audit on the same URL may return different AI findings due to LLM non-determinism. For a defensible deliverable, run at least 3 audits and report only findings that appear consistently."
    },
    journey: {
      status: "queued",
      completionConfidence: "unknown",
      blockers: [],
      completedActions: []
    },
    scores: buildScores([], 0),
    regulatorySummary: {},
    steps: [],
    findings: [],
    errors: []
  };
  audits.set(audit.id, audit);
  runAudit(audit).catch(error => {
    audit.status = "failed";
    audit.updatedAt = new Date().toISOString();
    audit.errors.push(error.message);
  });
  return audit;
}

async function runAudit(audit) {
  audit.status = "running";
  audit.updatedAt = new Date().toISOString();

  let result;
  try {
    result = await runPlaywrightJourney(audit);
  } catch (error) {
    audit.errors.push(`Live browser capture unavailable: ${error.message}`);
    result = {
      steps: [],
      journey: {
        status: "blocked",
        completionConfidence: "none",
        blockers: [{
          type: "browser-unavailable",
          message: "The audit could not start because the browser automation runtime was unavailable.",
          requestedAction: "Install Playwright/Chrome support or run the app in an environment where Chromium can launch."
        }],
        completedActions: []
      }
    };
  }

  audit.steps = result.steps;
  audit.journey = result.journey || assessJourney(result.steps);
  audit.findings = analyzeJourney(audit, result.steps);

  // Desktop vision pass
  const visionResult = await runVisionModelAudit(audit, result.steps);
  audit.vision = visionResult.meta;
  audit.findings = dedupeFindings(audit.findings.concat(visionResult.findings));

  // Mobile viewport pass (#10 fix)
  const mobileResult = await runMobilePass(audit);
  audit.mobile = mobileResult.meta;
  audit.findings = dedupeFindings(audit.findings.concat(mobileResult.findings));

  // Scores with reliability tracking (#5 fix)
  audit.scores = buildScores(audit.findings, result.steps.length, {
    errors: audit.errors,
    journeyComplete: audit.journey.status === "complete",
    visionComplete: visionResult.meta.status === "complete",
    mobileComplete: mobileResult.meta.status === "complete"
  });

  // Regulatory risk summary (#12 fix)
  audit.regulatorySummary = buildRegulatorySummary(audit.findings);

  audit.summary = summarizeFindings(audit.findings, result.steps, audit.journey, audit.scores);
  audit.status = "complete";
  audit.updatedAt = new Date().toISOString();
}

async function runPlaywrightJourney(audit) {
  const { chromium } = await import("playwright");
  const executablePath = findSystemBrowser();
  const browser = await chromium.launch({
    headless: true,
    ...(executablePath ? { executablePath } : {})
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    locale: "en-IN",
    userAgent: "DarkPatternJourneyAuditor/0.1"
  });
  const page = await context.newPage();
  const steps = [];
  let journey;
  const dir = path.join(auditDir, audit.id);
  await fs.mkdir(dir, { recursive: true });

  try {
    await page.goto(audit.url, { waitUntil: "domcontentloaded", timeout: 45_000 });
    await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});
    await handleInitialInterruptions(page);
    await captureStep(page, audit, steps, "Landing page", "Opened the target website.");
    if (process.env.GEMINI_API_KEY) {
      journey = await performGeminiGuidedJourney(page, audit, steps);
    } else {
      journey = await performTaskJourney(page, audit, steps);
    }
  } finally {
    await browser.close();
  }

  return { steps, journey: journey || assessJourney(steps) };
}

function findSystemBrowser() {
  const candidates = [
    process.env.CHROME_PATH,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser"
  ].filter(Boolean);
  return candidates.find(candidate => existsSync(candidate)) || "";
}

async function captureStep(page, audit, steps, title, action) {
  const index = steps.length + 1;
  const filename = `step-${String(index).padStart(2, "0")}.png`;
  const filepath = path.join(auditDir, audit.id, filename);
  await page.screenshot({ path: filepath, fullPage: true });
  const text = await page.locator("body").innerText({ timeout: 5000 }).catch(() => "");
  const inspection = await inspectCurrentPage(page).catch(error => ({ error: error.message }));
  const url = page.url();
  steps.push({
    index,
    title,
    action,
    url,
    screenshot: `/audits/${audit.id}/${filename}`,
    text: text.slice(0, 20_000),
    inspection
  });
}

async function performTaskJourney(page, audit, steps) {
  const task = parseTask(audit.task);
  const lower = audit.task.toLowerCase();
  const blockers = [];
  const completedActions = ["Opened the target website."];

  let currentInspection = steps.at(-1)?.inspection || {};
  const landingGate = await resolveLoginGate(page, currentInspection, audit.task, completedActions);
  currentInspection = landingGate.inspection;
  if (landingGate.blocker) {
    blockers.push(landingGate.blocker);
    return assessJourney(steps, blockers, completedActions);
  }

  if (task.wantsOffers) {
    const clickedOffers = await clickBestLinkOrButton(page, ["offers", "deals", "sale", "discount", "clearance", "today"], { avoidDanger: true });
    if (!clickedOffers) {
      blockers.push({
        type: "path-unclear",
        message: "Could not find a reliable offers/deals entry point for the requested task.",
        requestedAction: "Provide a more specific path, category URL, or task wording."
      });
      return assessJourney(steps, blockers, completedActions);
    }
    await settle(page);
    await captureStep(page, audit, steps, "Offer discovery", "Opened an offers/deals entry point relevant to the task.");
    completedActions.push("Opened an offers/deals entry point.");
    currentInspection = steps.at(-1)?.inspection || {};
    const offersGate = await resolveLoginGate(page, currentInspection, audit.task, completedActions);
    currentInspection = offersGate.inspection;
    if (offersGate.blocker) return assessJourney(steps, blockers.concat(offersGate.blocker), completedActions);
  }

  if (task.query) {
    const searched = await useSearch(page, task.query);
    if (!searched) {
      blockers.push({
        type: "search-unavailable",
        message: `Could not find a reliable site search control for "${task.query}".`,
        requestedAction: "Provide a direct product/category URL or a site-specific path for the task."
      });
      return assessJourney(steps, blockers, completedActions);
    }
    await settle(page);
    await captureStep(page, audit, steps, "Task search", `Searched for "${task.query}" using the site's own search control.`);
    completedActions.push(`Searched for "${task.query}".`);
    currentInspection = steps.at(-1)?.inspection || {};
    const searchGate = await resolveLoginGate(page, currentInspection, audit.task, completedActions);
    currentInspection = searchGate.inspection;
    if (searchGate.blocker) return assessJourney(steps, blockers.concat(searchGate.blocker), completedActions);

    const openedResult = await clickRelevantResult(page, task.query);
    if (!openedResult) {
      blockers.push({
        type: "result-not-found",
        message: `The crawler could not select a trustworthy result related to "${task.query}".`,
        requestedAction: "Provide the exact product/category URL or make the task more specific."
      });
      return assessJourney(steps, blockers, completedActions);
    }
    await settle(page);
    await captureStep(page, audit, steps, "Relevant result", `Opened a result related to "${task.query}".`);
    completedActions.push(`Opened a result related to "${task.query}".`);
  } else if (/\b(plan|pricing|subscribe|signup|sign up|register|account)\b/i.test(lower)) {
    const openedEntry = await clickBestLinkOrButton(page, ["pricing", "plans", "subscribe", "sign up", "register", "account"], { avoidDanger: true });
    if (!openedEntry) {
      blockers.push({
        type: "path-unclear",
        message: "Could not find a reliable entry point for the requested account, subscription, or pricing flow.",
        requestedAction: "Provide the relevant page URL or more exact navigation instructions."
      });
      return assessJourney(steps, blockers, completedActions);
    }
    await settle(page);
    await captureStep(page, audit, steps, "Entry flow", "Opened a relevant entry point for the requested flow.");
    completedActions.push("Opened a relevant entry point for the requested flow.");
  }

  if (/\b(buy|purchase|cart|checkout|order|book|subscribe)\b/i.test(lower)) {
    const progressed = await clickBestLinkOrButton(page, ["add to cart", "add to basket", "cart", "continue", "checkout", "subscribe", "start"], { stopBeforePayment: true });
    if (!progressed) {
      blockers.push({
        type: "conversion-path-unclear",
        message: "Could not safely identify the next conversion action for the requested task.",
        requestedAction: "Provide a more specific path or allow credentials/session setup if the site blocks progression."
      });
      return assessJourney(steps, blockers, completedActions);
    }
    await settle(page);
    await captureStep(page, audit, steps, "Conversion boundary", "Advanced toward the conversion flow and stopped before payment or irreversible action.");
    completedActions.push("Advanced toward the conversion boundary without payment or irreversible action.");
  }

  if (steps.length < 2) {
    await page.waitForTimeout(800);
    await captureStep(page, audit, steps, "General dark-pattern scan", "Captured the current page for DOM, visual, accessibility, and flow analysis.");
    completedActions.push("Captured a general dark-pattern scan of the current page.");
  }

  return assessJourney(steps, blockers, completedActions);
}

// ---------------------------------------------------------------------------
// Gemini-guided agentic navigation
// ---------------------------------------------------------------------------

async function performGeminiGuidedJourney(page, audit, steps) {
  const MAX_ITERATIONS = 8;
  const MAX_STUCK = 2;
  const completedActions = [];
  const blockers = [];
  let stuckCount = 0;
  let loginDismissAttempts = 0;

  for (let iteration = 0; iteration < MAX_ITERATIONS; iteration++) {
    const currentStep = steps.at(-1);
    if (!currentStep?.screenshot) break;

    const imagePath = path.join(auditDir, audit.id, path.basename(currentStep.screenshot));
    const image = await fs.readFile(imagePath).catch(() => null);
    if (!image) break;

    // Clickable elements from last inspection. `i` must be assigned before any
    // filtering so it keeps matching the data-gemini-id set at inspection time.
    // Anchors with non-navigable hrefs (e.g. Amazon's skip-links whose href is
    // a literal CSS selector) are dropped — clicking them 404s the journey.
    // Duplicate (tag, text, href) entries are collapsed so the element budget
    // isn't exhausted by repeated nav links before content links appear.
    const seenClickables = new Set();
    const clickables = (currentStep.inspection?.interactive || [])
      .map((el, i) => ({
        i,
        tag: el.tag,
        text: el.text.slice(0, 80),
        href: el.href || "",
        disabled: el.disabled
      }))
      .filter(el => {
        if (el.disabled || (el.tag === "a" && !isNavigableHref(el.href))) return false;
        if (!el.text && !el.href) return false;
        const key = `${el.tag}|${el.text}|${el.href}`;
        if (seenClickables.has(key)) return false;
        seenClickables.add(key);
        return true;
      })
      .slice(0, 80)
      .map(el => ({ i: el.i, tag: el.tag, text: el.text, href: el.href.slice(0, 60) }));

    // Text inputs (fetched live so indices are fresh)
    const textInputs = await page.locator(
      "input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=checkbox]):not([type=radio]), textarea"
    ).evaluateAll(nodes =>
      nodes.slice(0, 10).map((n, i) => {
        n.setAttribute("data-gemini-input", String(i));
        return {
          i,
          type: n.getAttribute("type") || "text",
          placeholder: n.getAttribute("placeholder") || n.getAttribute("name") || n.getAttribute("id") || "",
          visible: n.offsetWidth > 0 && n.offsetHeight > 0
        };
      })
    ).catch(() => []);

    let action;
    try {
      action = await askGeminiForNextAction({
        task: audit.task,
        url: currentStep.url,
        pageText: (currentStep.inspection?.bodyText || "").slice(0, 1500),
        clickables,
        textInputs: textInputs.filter(inp => inp.visible),
        completedActions,
        image
      });
    } catch (err) {
      blockers.push({ type: "gemini-error", message: `Gemini navigation error: ${err.message}`, requestedAction: "Check your GEMINI_API_KEY and model availability." });
      break;
    }

    if (action.type === "done") {
      completedActions.push(action.description || "Task journey complete.");
      break;
    }

    if (action.type === "blocked") {
      // Soft-login policy: if the block is login-related, try dismissing the
      // prompt and continuing as a guest before accepting the block.
      const loginRelated = /log\s?in|sign\s?in|sign\s?up|credential|password|otp|authenticat|account required/i
        .test(`${action.reason || ""} ${action.suggestion || ""}`);
      if (loginRelated && loginDismissAttempts < 2) {
        loginDismissAttempts++;
        const dismissed = await dismissLoginPrompt(page).catch(() => false);
        if (dismissed) {
          await settle(page);
          await captureStep(page, audit, steps, "Login prompt dismissed", "Dismissed a login prompt to continue the journey without signing in.");
          completedActions.push("Dismissed a login prompt and continued without signing in.");
          continue;
        }
      }
      blockers.push({
        type: loginRelated ? "hard-login-wall" : "gemini-navigation-blocked",
        message: loginRelated
          ? `${action.reason || "Login is required to proceed."} A dismiss attempt did not remove the login requirement, so this appears to be a hard login wall.`
          : (action.reason || "Gemini determined the journey cannot continue."),
        requestedAction: action.suggestion || "Provide credentials or a more specific starting URL."
      });
      break;
    }

    const urlBeforeAction = currentStep.url;
    let actionDesc = action.description || action.type;
    try {
      await executeGeminiAction(page, action, clickables, textInputs.filter(inp => inp.visible));
    } catch (err) {
      actionDesc = `${actionDesc} (failed: ${err.message})`;
    }

    completedActions.push(actionDesc);
    await settle(page);
    await captureStep(page, audit, steps, `Gemini step ${steps.length}`, actionDesc);

    // Detect stuck loop: if URL did not change after the action, nothing navigated
    const newStep = steps.at(-1);
    if (newStep && newStep.url === urlBeforeAction && action.type === "click") {
      stuckCount++;
      if (stuckCount >= MAX_STUCK) {
        blockers.push({
          type: "journey-stuck",
          message: `Navigation stuck on ${urlBeforeAction} — the page did not change after ${stuckCount} consecutive click attempts.`,
          requestedAction: "The element may require authentication, JavaScript interaction, or a different entry point. Try a more specific starting URL or provide login credentials."
        });
        break;
      }
    } else {
      stuckCount = 0;
    }
  }

  return assessJourney(steps, blockers, completedActions);
}

// Some sites ship anchors whose href is not a real URL — e.g. Amazon's
// accessibility skip-links use href=".s-asin a:has(h2)" (a CSS selector) and
// rely on their own JS to intercept the click. A synthetic click navigates to
// the literal href and lands on a 404, so such anchors must not be offered to
// the navigation model.
function isNavigableHref(href) {
  if (!href) return true; // plain <a> without href acts like a button
  if (/^(#|javascript:)/i.test(href)) return true; // in-page / scripted, no navigation
  if (/\s/.test(href)) return false; // whitespace → selector or junk
  if (/^(https?:\/\/|\/|\?|\.\/|\.\.\/)/i.test(href)) return true;
  // Bare relative paths ("page.html", "shop/deals") are fine; anything with
  // selector syntax (".class", ":has(", "[attr]") is not.
  return !/^[.:[]/.test(href);
}

async function askGeminiForNextAction({ task, url, pageText, clickables, textInputs, completedActions, image }) {
  const clickableList = clickables.length
    ? clickables.map(el => `[${el.i}] <${el.tag}> "${el.text}"${el.href ? ` → ${el.href}` : ""}`).join("\n")
    : "(none detected)";

  const inputList = textInputs.length
    ? textInputs.map(inp => `[INPUT ${inp.i}] type="${inp.type}" placeholder="${inp.placeholder}"`).join("\n")
    : "(none detected)";

  const prompt = [
    "You are an AI agent navigating a real website to complete a user task, in order to observe dark patterns along the journey.",
    "",
    `Task: ${task}`,
    `Current URL: ${url}`,
    `Actions taken so far: ${completedActions.length ? completedActions.join(" → ") : "None yet"}`,
    "",
    "Clickable elements visible on page (use the [N] index to select):",
    clickableList,
    "",
    "Text input fields (use [INPUT N] index to type into):",
    inputList,
    "",
    `Page text snippet: ${pageText}`,
    "",
    "Decide the single best NEXT action. Return ONLY a valid JSON object, no extra text:",
    "{",
    "  \"type\": \"click\" | \"type\" | \"scroll_down\" | \"done\" | \"blocked\",",
    "  \"clickIndex\": 3,          // required for 'click': [N] index from clickable list",
    "  \"inputIndex\": 0,          // required for 'type': [INPUT N] index",
    "  \"text\": \"search query\",   // required for 'type': what to enter (press Enter after)",
    "  \"description\": \"Human readable description of this action\",",
    "  \"reason\": \"...\",           // for 'blocked' only",
    "  \"suggestion\": \"...\"        // for 'blocked' only",
    "}",
    "",
    "Rules:",
    "- Use ONLY [N] indices that literally appear in the clickable list above — never invent an index. If the element you want is not listed, return 'scroll_down' instead.",
    "- Dismiss cookie/consent banners first — prefer reject/decline/necessary only.",
    "- NEVER click payment, confirm order, or enter real personal data. NEVER enter credentials or attempt to log in.",
    "- Return 'done' when the task journey is complete OR after capturing 4+ meaningful steps.",
    "- If a login/sign-in popup or modal appears but can be dismissed (a close/✕ button, 'skip', 'not now', 'maybe later', or 'continue as guest' option), click that dismiss option and continue the journey WITHOUT logging in.",
    "- Return 'blocked' for login ONLY when it is a hard wall: there is no way to dismiss it, or it keeps reappearing and blocks all further progress.",
    "- Return 'scroll_down' if important content is likely below the fold.",
    "- Only return valid JSON, nothing else."
  ].join("\n");

  const data = await callGeminiApi({
    parts: [
      { text: prompt },
      { inline_data: { mime_type: "image/png", data: image.toString("base64") } }
    ],
    generationConfig: { maxOutputTokens: 400, temperature: 0.1 }
  });
  const text = extractResponseText(data);
  return parseJsonObject(text);
}

async function executeGeminiAction(page, action, clickables, textInputs) {
  if (action.type === "scroll_down") {
    await page.evaluate(() => window.scrollBy(0, Math.round(window.innerHeight * 0.75)));
    await page.waitForTimeout(400);
    return;
  }

  if (action.type === "click") {
    // Look up by the [N] label shown to the model (the element's original
    // inspection index), not by array position — the list is filtered, so
    // positions and labels no longer coincide.
    const el = clickables.find(item => item.i === action.clickIndex);
    if (!el) throw new Error(`clickIndex ${action.clickIndex} does not match any offered element (${clickables.length} offered).`);
    
    // Strategy 1: Target the exact DOM element via unique ID assigned during inspection
    const target = page.locator(`[data-gemini-id="${el.i}"]`).first();
    
    try {
      await target.click({ timeout: 3000 });
      return;
    } catch (err) {
      // Strategy 2: If intercepted or outside viewport, try a force click
      try {
        await target.click({ force: true, timeout: 2000 });
        return;
      } catch (forceErr) {
        // Strategy 3: Pure DOM native click as absolute last resort
        try {
          await target.evaluate(node => node.click());
          await page.waitForTimeout(1000);
          return;
        } catch (evalErr) {
          throw new Error(`Click failed on exact element [${el.i}] "${el.text}": ${err.message.split("\n")[0]}`);
        }
      }
    }
  }

  if (action.type === "type") {
    // Same label-vs-position rule as clicks: [INPUT N] labels carry the
    // element's original index, so match on `i` rather than array position.
    const requested = action.inputIndex ?? 0;
    const idx = (textInputs.find(inp => inp.i === requested) ?? textInputs[0])?.i ?? 0;
    const locator = page.locator(`[data-gemini-input="${idx}"]`).first();
    
    try {
      await locator.fill(action.text || "", { timeout: 3000 });
      await page.waitForTimeout(200);
      await locator.press("Enter").catch(() => {});
    } catch (err) {
      // Fallback: try force fill
      await locator.fill(action.text || "", { force: true, timeout: 2000 }).catch(() => {});
      await locator.press("Enter").catch(() => {});
    }
    return;
  }
}

// ---------------------------------------------------------------------------

function parseTask(task) {
  const lower = task.toLowerCase();
  const stopWords = new Set(["buy", "purchase", "find", "search", "look", "for", "a", "an", "the", "from", "offers", "offer", "deals", "deal", "page", "and", "then", "go", "to", "until", "cart", "checkout", "review", "inspect", "choose", "discounted", "something"]);
  const words = task
    .replace(/https?:\/\/\S+/gi, "")
    .replace(/[^a-z0-9\s-]/gi, " ")
    .split(/\s+/)
    .map(word => word.trim().toLowerCase())
    .filter(word => word.length > 2 && !stopWords.has(word));
  return {
    wantsOffers: /\b(offer|offers|deal|deals|sale|discount|clearance)\b/i.test(lower),
    query: /\b(audit|inspect|review|scan|analy[sz]e)\b/i.test(lower)
      ? ""
      : /\b(search|find|buy|purchase|shop|order|book|choose|select|product|item|headphone|phone|laptop|shoe|shirt|ticket|plan|subscription)\b/i.test(lower)
      ? words.slice(0, 5).join(" ")
      : ""
  };
}

async function handleInitialInterruptions(page) {
  await clickBestLinkOrButton(page, ["reject all", "decline", "necessary only", "continue without", "skip", "not now", "close"], { avoidDanger: true, quick: true }).catch(() => false);
}

async function dismissLoginPrompt(page) {
  let acted = false;
  await page.keyboard.press("Escape").catch(() => {});
  await page.waitForTimeout(400);

  acted = await clickBestLinkOrButton(page, [
    "continue as guest", "continue without", "skip for now", "skip login", "browse as guest",
    "maybe later", "not now", "no thanks", "remind me later", "skip", "close", "dismiss", "cancel"
  ], { avoidDanger: true, quick: true }).catch(() => false);

  if (!acted) {
    const closeSelectors = [
      "[role=dialog] [aria-label*=close i]",
      "[class*=modal i] [aria-label*=close i]",
      "[class*=popup i] [aria-label*=close i]",
      "[class*=overlay i] [aria-label*=close i]",
      "[aria-label*=close i]",
      "[class*=modal i] [class*=close i]",
      "[class*=popup i] [class*=close i]"
    ];
    for (const selector of closeSelectors) {
      const btn = page.locator(selector).first();
      if (!(await btn.isVisible().catch(() => false))) continue;
      await btn.click({ timeout: 1500 }).catch(() => null);
      acted = true;
      break;
    }
  }

  await page.waitForTimeout(500);
  return acted;
}

// Soft-login policy: a login prompt only blocks the journey when it cannot be
// dismissed. Try to close it and continue as a guest before giving up.
async function resolveLoginGate(page, inspection, task, completedActions) {
  let blocker = detectLoginBlocker(inspection, task);
  if (!blocker) return { blocker: null, inspection };

  for (let attempt = 0; attempt < 2; attempt++) {
    await dismissLoginPrompt(page).catch(() => false);
    const fresh = await inspectCurrentPage(page).catch(() => ({}));
    const still = detectLoginBlocker(fresh, task);
    if (!still) {
      completedActions.push("Dismissed a login prompt and continued the journey without signing in.");
      return { blocker: null, inspection: fresh };
    }
    blocker = still;
  }

  return {
    blocker: {
      ...blocker,
      type: "hard-login-wall",
      message: `${blocker.message} The login prompt could not be dismissed, so this appears to be a hard login wall.`
    },
    inspection
  };
}

async function useSearch(page, query) {
  const selectors = [
    "input[type=search]",
    "input[name*=search i]",
    "input[id*=search i]",
    "input[placeholder*=search i]",
    "input[aria-label*=search i]",
    "textarea[placeholder*=search i]"
  ];
  for (const selector of selectors) {
    const input = page.locator(selector).first();
    if (!(await input.isVisible().catch(() => false))) continue;
    await input.fill(query, { timeout: 3000 }).catch(() => {});
    await input.press("Enter").catch(async () => {
      await clickBestLinkOrButton(page, ["search", "submit"], { avoidDanger: true, quick: true });
    });
    return true;
  }
  return false;
}

async function clickRelevantResult(page, query) {
  const terms = query.split(/\s+/).filter(Boolean);
  const candidates = await page.locator("a").evaluateAll((nodes, termsFromNode) => {
    const terms = termsFromNode;
    const deny = /(sponsored|advertisement|privacy|terms|login|sign in|wishlist|share|filter|sort|next|previous)/i;
    return nodes.map((node, index) => {
      const text = (node.textContent || node.getAttribute("aria-label") || "").trim();
      const href = node.getAttribute("href") || "";
      const rect = node.getBoundingClientRect();
      const visible = rect.width > 20 && rect.height > 20 && getComputedStyle(node).visibility !== "hidden" && getComputedStyle(node).display !== "none";
      const haystack = `${text} ${href}`.toLowerCase();
      const score = terms.reduce((sum, term) => sum + (haystack.includes(term.toLowerCase()) ? 2 : 0), 0) + (/product|item|dp\/|\/p\/|shop|detail/i.test(href) ? 1 : 0);
      return { index, text, visible, denied: deny.test(text), score };
    }).filter(item => item.visible && !item.denied && item.score > 0).sort((a, b) => b.score - a.score).slice(0, 1);
  }, terms).catch(() => []);

  if (!candidates.length) return false;
  await page.locator("a").nth(candidates[0].index).click({ timeout: 5000 }).catch(() => null);
  return true;
}

async function clickBestLinkOrButton(page, labels, options = {}) {
  const deny = options.stopBeforePayment
    ? /\b(place order|pay now|confirm payment|complete purchase|submit order|finalize|book now and pay)\b/i
    : /\b(place order|pay now|confirm payment|complete purchase|submit order)\b/i;
  const selectors = "button, a, [role=button], input[type=submit], input[type=button]";
  const escapedLabels = labels.map(label => label.toLowerCase());
  const candidates = await page.locator(selectors).evaluateAll((nodes, data) => {
    const labels = data.labels;
    return nodes.map((node, index) => {
      const style = getComputedStyle(node);
      const rect = node.getBoundingClientRect();
      const text = (node.textContent || node.getAttribute("aria-label") || node.getAttribute("value") || "").trim();
      const haystack = text.toLowerCase();
      const score = labels.reduce((sum, label) => sum + (haystack.includes(label) ? label.length : 0), 0);
      return {
        index,
        text,
        score,
        visible: rect.width > 16 && rect.height > 16 && style.display !== "none" && style.visibility !== "hidden"
      };
    }).filter(item => item.visible && item.score > 0).sort((a, b) => b.score - a.score).slice(0, 5);
  }, { labels: escapedLabels }).catch(() => []);

  for (const candidate of candidates) {
    if (deny.test(candidate.text)) continue;
    await page.locator(selectors).nth(candidate.index).click({ timeout: options.quick ? 1500 : 5000 }).catch(() => null);
    return true;
  }
  return false;
}

async function settle(page) {
  await page.waitForLoadState("domcontentloaded", { timeout: 8000 }).catch(() => {});
  // Force all links to open in the same tab so the journey doesn't get lost when clicking products
  await page.evaluate(() => {
    document.querySelectorAll('a[target="_blank"]').forEach(a => a.removeAttribute('target'));
  }).catch(() => {});
  await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(800);
}

function detectLoginBlocker(inspection = {}, task = "") {
  const body = `${inspection.bodyText || ""}`.toLowerCase();
  const controls = (inspection.interactive || []).map(item => item.text).join(" ").toLowerCase();
  const loginLanguage = /\b(sign in|log in|login|create account|register|verify otp|enter password|continue with google|continue with phone|authentication required)\b/i.test(`${body} ${controls}`);
  const contentGate = /\b(to continue|please sign in|required to continue|members only|session expired|access your account)\b/i.test(body);
  const taskNeedsAccount = /\b(account|checkout|cart|order|purchase|buy|book|subscribe|profile|settings)\b/i.test(task);
  if (loginLanguage && (contentGate || taskNeedsAccount)) {
    return {
      type: "credentials-required",
      message: "The journey appears to require login or account verification before the task can continue.",
      requestedAction: "Provide a test account/session or start from a URL that is already authenticated. Do not use personal production credentials."
    };
  }
  return null;
}

function assessJourney(steps, blockers = [], completedActions = []) {
  if (blockers.length) {
    return {
      status: steps.length > 0 ? "partial" : "blocked",
      completionConfidence: steps.length > 1 ? "partial" : "low",
      blockers,
      completedActions
    };
  }
  return {
    status: "complete",
    completionConfidence: steps.length > 1 ? "high" : "medium",
    blockers: [],
    completedActions
  };
}

async function inspectCurrentPage(page) {
  return page.evaluate(() => {
    const visible = el => {
      const style = getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      return style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0" && rect.width > 0 && rect.height > 0;
    };
    const textOf = el => (el.textContent || el.getAttribute("aria-label") || el.getAttribute("value") || el.querySelector("img")?.getAttribute("alt") || "").trim();
    const htmlOf = el => el.outerHTML.slice(0, 320);
    const rgbaAlpha = value => {
      const match = String(value).match(/rgba?\(([^)]+)\)/i);
      if (!match) return 1;
      const parts = match[1].split(",").map(part => Number(part.trim()));
      return parts.length === 4 ? parts[3] : 1;
    };
    const isTransparent = value => /transparent/i.test(value) || rgbaAlpha(value) < 0.2 || value === "rgba(0, 0, 0, 0)";
    const selectorAll = selector => Array.from(document.querySelectorAll(selector));

    const interactive = selectorAll("button, a, [role='button'], input[type='submit'], input[type='button']").filter(visible).map((el, i) => {
      el.setAttribute("data-gemini-id", String(i));
      const rect = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      return {
        text: textOf(el).slice(0, 180),
        tag: el.tagName.toLowerCase(),
        html: htmlOf(el),
        href: el.getAttribute("href") || "",
        ariaLabel: el.getAttribute("aria-label") || "",
        disabled: el.hasAttribute("disabled") || el.getAttribute("aria-disabled") === "true",
        width: Math.round(rect.width),
        height: Math.round(rect.height),
        area: Math.round(rect.width * rect.height),
        top: Math.round(rect.top),
        left: Math.round(rect.left),
        bgColor: style.backgroundColor,
        color: style.color,
        opacity: Number(style.opacity || 1),
        fontSize: Number.parseFloat(style.fontSize || "0"),
        cursor: style.cursor,
        animation: `${style.animationName} ${style.animationDuration} ${style.transitionDuration}`.trim()
      };
    });

    const consentBanners = selectorAll([
      "[class*='cookie']", "[class*='consent']", "[class*='gdpr']", "[class*='privacy-banner']",
      "[id*='cookie']", "[id*='consent']", "[id*='gdpr']", "[role='dialog'][aria-label*='consent' i]"
    ].join(",")).filter(visible).map(banner => {
      const buttons = Array.from(banner.querySelectorAll("button, a, [role='button'], input[type='button'], input[type='submit']")).filter(visible).map(el => {
        const rect = el.getBoundingClientRect();
        const style = getComputedStyle(el);
        const text = textOf(el);
        return {
          text,
          html: htmlOf(el),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
          area: Math.round(rect.width * rect.height),
          bgColor: style.backgroundColor,
          color: style.color,
          opacity: Number(style.opacity || 1),
          isAccept: /accept|agree|allow|ok|got\s*it|i\s*agree|yes|enable/i.test(text),
          isReject: /reject|decline|deny|no thanks|necessary|opt.?out|manage|settings|close|dismiss/i.test(text)
        };
      });
      const rect = banner.getBoundingClientRect();
      return { html: htmlOf(banner), top: Math.round(rect.top), height: Math.round(rect.height), buttons };
    });

    const checkedInputs = selectorAll("input[type='checkbox']:checked, input[type='radio']:checked").map(el => ({
      type: el.getAttribute("type") || "",
      name: el.getAttribute("name") || "",
      id: el.id || "",
      value: el.getAttribute("value") || "",
      label: (el.closest("label")?.textContent || document.querySelector(`label[for='${CSS.escape(el.id || "")}']`)?.textContent || "").trim().slice(0, 180),
      html: htmlOf(el)
    }));

    const hiddenInputs = selectorAll("input[type='hidden']").map(el => ({
      name: el.getAttribute("name") || "",
      value: el.getAttribute("value") || "",
      html: htmlOf(el)
    }));

    const forms = selectorAll("form").map(form => {
      const fields = Array.from(form.querySelectorAll("input:not([type='hidden']):not([type='submit']):not([type='button']), select, textarea"));
      const text = form.textContent || "";
      return {
        html: htmlOf(form),
        fieldCount: fields.length,
        hasEmail: !!form.querySelector("[type='email'], [name*='email' i]"),
        hasPhone: !!form.querySelector("[type='tel'], [name*='phone' i], [name*='mobile' i]"),
        hasAddress: !!form.querySelector("[name*='address' i], [name*='street' i], [name*='city' i]"),
        hasNewsletter: /newsletter|marketing|promo|updates|subscribe/i.test(text)
      };
    });

    const visibleModals = selectorAll("[role='dialog'], [class*='modal'], [class*='popup'], [class*='overlay']").filter(visible).map(el => htmlOf(el));
    const scripts = selectorAll("script[src]").map(el => el.getAttribute("src") || "");
    const inlineScripts = selectorAll("script:not([src])").map(el => el.textContent || "").join("\n").slice(0, 20000);
    const bodyText = document.body?.textContent || "";

    const overlayTraps = selectorAll("div, span, a").filter(el => {
      const style = getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      const z = Number.parseInt(style.zIndex || "0", 10);
      return ["fixed", "absolute"].includes(style.position) && Number(style.opacity || 1) < 0.1 && rect.width > 200 && rect.height > 200 && z > 100;
    }).map(el => htmlOf(el));

    const ariaMismatches = interactive.filter(item => item.ariaLabel && item.text && item.ariaLabel.toLowerCase() !== item.text.toLowerCase() && item.text.length > 2).slice(0, 8);
    const focusTrapCandidates = selectorAll("[role='dialog'], [class*='consent'], [class*='cookie']").filter(visible).filter(modal => {
      const focusable = modal.querySelectorAll("button, a, input, [tabindex]");
      const close = modal.querySelector("[class*='close'], [aria-label*='close' i], button[class*='dismiss'], [aria-label*='dismiss' i]");
      return focusable.length > 0 && !close;
    }).map(el => htmlOf(el));

    const shareControls = interactive.filter(item => /share|facebook|twitter|linkedin|whatsapp|copy link/i.test(`${item.text} ${item.href}`));
    const mainContent = document.querySelector("main, article") || document.body;
    const mainRect = mainContent?.getBoundingClientRect();
    const shareArea = shareControls.reduce((sum, item) => sum + item.area, 0);
    const contentArea = mainRect ? Math.max(1, mainRect.width * mainRect.height) : 1;

    const entryPoints = interactive.filter(item => /subscribe|sign.?up|register|join|start|get.?started|create.?account|try now/i.test(item.text));
    const exitPoints = interactive.filter(item => /unsubscribe|cancel|opt.?out|delete.?account|close.?account|deactivate|remove|reject|decline/i.test(item.text));
    const confirmDialogs = visibleModals.filter(html => /are you sure|confirm|keep my|continue cancellation|cancel-confirm/i.test(html));

    const hasCookieBanner = consentBanners.length > 0;
    const trackerDomains = ["google-analytics", "googletagmanager", "facebook", "hotjar", "clarity.ms", "tiktok", "doubleclick", "segment", "mixpanel", "amplitude"];

    return {
      title: document.title,
      bodyText: bodyText.slice(0, 20000),
      interactive: interactive.slice(0, 180),
      consentBanners,
      checkedInputs,
      hiddenInputs,
      forms,
      visibleModals,
      notificationPrompts: visibleModals.concat(interactive.map(i => i.html)).filter(html => /notification|push|enable.*notif|allow.*notif/i.test(html)).slice(0, 5),
      countdowns: selectorAll("[class*='countdown'], [class*='timer'], [class*='clock'], [data-countdown], [class*='time-left']").filter(visible).map(el => ({ text: textOf(el), html: htmlOf(el) })).filter(item => /\d+\s*[:\-]\s*\d+/.test(item.text)).slice(0, 8),
      trackingScripts: hasCookieBanner ? scripts.filter(src => trackerDomains.some(domain => src.includes(domain))).slice(0, 12) : [],
      hasTimerScript: /setInterval|setTimeout/.test(inlineScripts) && /countdown|timer/i.test(inlineScripts),
      overlayTraps: overlayTraps.slice(0, 5),
      ariaMismatches,
      focusTrapCandidates,
      shareAreaRatio: shareArea / contentArea,
      fakeDisabled: interactive.filter(item => !item.disabled && item.opacity < 0.45 && item.cursor !== "not-allowed").slice(0, 8),
      animatedCtas: interactive.filter(item => {
        const el = Array.from(document.querySelectorAll("button, a, [role='button'], input[type='submit'], input[type='button']")).find(node => textOf(node) === item.text);
        if (!el) return false;
        const style = getComputedStyle(el);
        const animated = style.animationName !== "none" && Number.parseFloat(style.animationDuration || "0") > 0;
        return animated && /buy|subscribe|checkout|deal|offer|accept|start/i.test(item.text);
      }).slice(0, 8),
      entryPoints: entryPoints.slice(0, 8),
      exitPoints: exitPoints.slice(0, 8),
      confirmDialogs: confirmDialogs.slice(0, 5),
      transparentColor: isTransparent("rgba(0, 0, 0, 0)")
    };
  });
}

function analyzeJourney(audit, steps) {
  const findings = [];
  if (!steps.length) return findings;
  for (const step of steps) {
    findings.push(...scanTextPatterns(step));
    findings.push(...scanDomPatterns(step));
    findings.push(...scanVisualPatterns(step));
    findings.push(...scanDeepCodePatterns(step));
    findings.push(...scanAccessibilityPatterns(step));
    findings.push(...scanFlowPatterns(step));
  }

  if (findings.length === 0) {
    findings.push(makeFinding("manual-review", {
      label: "Manual visual review recommended",
      severity: "low",
      category: "manual-review",
      principle: "transparency",
      regulation: [],
      detect: "manual",
      why: "No rule-based trigger was found, but some dark patterns are contextual, personalized, or require a true multimodal model.",
      recommendation: "Review screenshots manually or connect a visual model pass for contextual classification."
    }, steps[0] || {}, "No automated trigger was found.", ["No DOM, text, visual, deep-code, accessibility, or flow rule fired."]));
  }

  return dedupeFindings(findings);
}

function summarizeFindings(findings, steps, journey, scores) {
  const critical = findings.filter(item => item.severity === "critical").length;
  const high = findings.filter(item => item.severity === "high").length;
  const medium = findings.filter(item => item.severity === "medium").length;
  const low = findings.filter(item => item.severity === "low").length;
  const mobile = findings.filter(item => item.detect === "ai-vision-mobile").length;
  const journeyPrefix = journey?.status && journey.status !== "complete"
    ? `Journey ${journey.status}: ${journey.blockers?.[0]?.message || "the requested task could not be completed"}. `
    : "";
  const reliabilityWarning = scores?.scoreReliability && scores.scoreReliability !== "full"
    ? ` ⚠ Score reliability: ${scores.scoreReliability}. ${scores.scoreCaveats?.[0] || ""}`
    : "";
  const mobileNote = mobile > 0 ? ` (${mobile} mobile-specific)` : "";
  return `${journeyPrefix}${findings.length} finding${findings.length === 1 ? "" : "s"}${mobileNote} across ${steps.length} captured step${steps.length === 1 ? "" : "s"}: ${critical} critical, ${high} high, ${medium} medium, ${low} low.${reliabilityWarning}`;
}

function scanTextPatterns(step) {
  const findings = [];
  const text = `${step.text || ""}\n${step.inspection?.bodyText || ""}`;
  const textItems = step.inspection?.interactive?.length
    ? step.inspection.interactive.map(item => ({ text: item.text, html: item.html, interactive: true }))
    : [{ text, html: "", interactive: false }];

  // Detect if the page appears to be a real e-commerce/inventory page
  // to annotate scarcity findings with a verification note (#3 fix)
  const looksLikeRealRetailer = /\b(add to (cart|basket)|checkout|buy now|price|\$|€|£|₹|stock|inventory|in stock|out of stock|ships|delivery)\b/i.test(text);

  for (const item of textItems) {
    for (const pattern of urgencyPatterns) {
      const match = item.text.match(pattern);
      if (match) {
        const ruleId = /\d+\s*(left|remaining|available)/i.test(item.text) ? "DP-SU-02" : "DP-SU-03";
        const contextNote = looksLikeRealRetailer
          ? "⚠ Context note: This site shows signs of real inventory tracking. Verify with the site owner whether this claim is data-driven before reporting as a dark pattern."
          : "";
        findings.push(makeFinding(ruleId, ruleById.get(ruleId), step, match[0],
          [`Text: "${clip(item.text)}"`, item.html, contextNote].filter(Boolean)));
      }
    }
    for (const pattern of socialPressurePatterns) {
      const match = item.text.match(pattern);
      if (match) {
        const contextNote = looksLikeRealRetailer
          ? "⚠ Context note: Viewer/purchase counts may reflect real activity on high-traffic retail sites. Confirm whether numbers are fabricated or server-driven."
          : "";
        findings.push(makeFinding("DP-SP-01", ruleById.get("DP-SP-01"), step, match[0],
          [`Text: "${clip(item.text)}"`, contextNote].filter(Boolean)));
      }
    }
    for (const pattern of confirmshamingPatterns) {
      const match = item.text.match(pattern);
      if (match && (item.interactive || /no|skip|pass|decline/i.test(item.text))) findings.push(makeFinding("DP-CS-01", ruleById.get("DP-CS-01"), step, match[0], [`Text: "${clip(item.text)}"`]));
    }
    for (const pattern of fearLanguagePatterns) {
      const match = item.text.match(pattern);
      if (match) findings.push(makeFinding("DP-CS-03", ruleById.get("DP-CS-03"), step, match[0], [`Text: "${clip(item.text)}"`]));
    }
    for (const pattern of trickQuestionPatterns) {
      const match = item.text.match(pattern);
      if (match) findings.push(makeFinding("DP-MD-04", ruleById.get("DP-MD-04"), step, match[0], [`Text: "${clip(item.text)}"`]));
    }
  }
  return findings;
}

function scanDomPatterns(step) {
  const i = step.inspection || {};
  const findings = [];
  for (const input of i.checkedInputs || []) {
    const haystack = `${input.name} ${input.id} ${input.value} ${input.label}`;
    if (/newsletter|marketing|subscribe|promo|offer|update|notify|consent|agree|opt/i.test(haystack)) {
      findings.push(makeFinding("DP-SN-01", ruleById.get("DP-SN-01"), step, input.label || input.name || "checked input", [`Checked by default: ${clip(haystack)}`, input.html]));
    }
    if (/add-?on|extra|premium|upgrade|insurance|protect|warranty/i.test(haystack)) {
      findings.push(makeFinding("DP-SN-02", ruleById.get("DP-SN-02"), step, input.label || input.name || "preselected add-on", [`Preselected add-on: ${clip(haystack)}`, input.html]));
    }
  }

  for (const hidden of i.hiddenInputs || []) {
    if (/opt|subscribe|marketing|consent|agree|newsletter|promo|share|tracking/i.test(`${hidden.name} ${hidden.value}`) && hidden.value) {
      findings.push(makeFinding("DP-SN-04", ruleById.get("DP-SN-04"), step, `${hidden.name}=${hidden.value}`, [hidden.html]));
    }
  }

  for (const form of i.forms || []) {
    if (form.hasEmail && form.hasPhone && form.fieldCount >= 6 && !form.hasAddress) {
      findings.push(makeFinding("DP-PZ-01", ruleById.get("DP-PZ-01"), step, `${form.fieldCount} fields including phone/email`, [`Visible fields: ${form.fieldCount}`, form.html]));
    }
    if (form.hasNewsletter && /checkout|cart|payment|order/i.test(`${step.url} ${step.text}`) && !/optional|unsubscribe|opt.?out/i.test(step.text)) {
      findings.push(makeFinding("DP-FA-02", ruleById.get("DP-FA-02"), step, "Newsletter language appears inside a checkout-like flow.", [form.html]));
    }
  }

  if ((i.visibleModals || []).length >= 2) {
    findings.push(makeFinding("DP-NG-01", ruleById.get("DP-NG-01"), step, `${i.visibleModals.length} visible modal-like elements`, i.visibleModals.slice(0, 3)));
  }
  if ((i.notificationPrompts || []).length) {
    findings.push(makeFinding("DP-NG-02", ruleById.get("DP-NG-02"), step, "Notification prompt visible early in journey.", i.notificationPrompts));
  }
  if ((i.countdowns || []).length) {
    findings.push(makeFinding("DP-SU-01", ruleById.get("DP-SU-01"), step, i.countdowns[0].text, i.countdowns.map(item => `${item.text} ${item.html}`)));
  }
  if ((i.overlayTraps || []).length) {
    findings.push(makeFinding("DP-IF-07", ruleById.get("DP-IF-07"), step, `${i.overlayTraps.length} invisible overlay candidate(s)`, i.overlayTraps));
  }

  const body = `${step.text || ""} ${i.bodyText || ""}`;
  const hasSubscribe = /subscribe|sign.?up|create.?account|register|join/i.test(body);
  const hasExit = /unsubscribe|cancel|opt.?out|remove.?account|delete.?account|close.?account/i.test(body);
  // Only fire DP-OB-01 when the page is clearly a subscription/account flow, not just any page
  // with a newsletter footer or generic "sign up" link. Require at least one pricing/billing signal.
  const hasSubscriptionContext = /\b(plan|pricing|billed|billing|per month|per year|monthly|annually|free trial|subscription|membership|renew|upgrade)\b/i.test(body);
  if (hasSubscribe && !hasExit && hasSubscriptionContext) findings.push(makeFinding("DP-OB-01", ruleById.get("DP-OB-01"), step, "Subscribe/sign-up language appears without visible reversal language.", [`Page text includes entry language but no cancel/unsubscribe/delete account language.`]));
  if (/account|profile|settings/i.test(body) && !/delete.?account|close.?account|remove.?account/i.test(body) && /logout|sign out/i.test(body)) {
    findings.push(makeFinding("DP-OB-02", ruleById.get("DP-OB-02"), step, "Account area lacks visible deletion language.", ["Profile/settings text detected with no delete/close account path."]));
  }
  if (/auto.?renew|recurring\s+(charge|billing|payment)|will\s+be\s+charged\s+(again|monthly|annually)/i.test(body) && !/cancel\s+(anytime|subscription|renewal)|how\s+to\s+cancel/i.test(body)) {
    findings.push(makeFinding("DP-FA-04", ruleById.get("DP-FA-04"), step, "Auto-renewal mentioned without clear cancellation path.", []));
  }
  if (/delivery fee|handling fee|convenience fee|taxes calculated|extra charges|subscription renews|service fee/i.test(body)) {
    findings.push(makeFinding("DP-SN-03", ruleById.get("DP-SN-03"), step, "Fees or recurring charges appear in the flow.", ["Potential drip-pricing or late cost disclosure language detected."]));
  }
  if (/added to your cart|protection plan|extended warranty|auto-renew|trial starts|subscribe and save/i.test(body)) {
    findings.push(makeFinding("DP-SN-06", ruleById.get("DP-SN-06"), step, "Add-on/cart/subscription language detected.", []));
  }
  return findings;
}

function scanVisualPatterns(step) {
  const i = step.inspection || {};
  const findings = [];
  for (const banner of i.consentBanners || []) {
    const accept = (banner.buttons || []).find(button => button.isAccept);
    const reject = (banner.buttons || []).find(button => button.isReject);
    if (accept && !reject) {
      findings.push(makeFinding("DP-IF-03", ruleById.get("DP-IF-03"), step, "Consent banner has accept but no equally visible reject/manage option.", [banner.html]));
    }
    if (accept && reject) {
      const ratio = reject.area ? accept.area / reject.area : 0;
      if (ratio > 2) findings.push(makeFinding("DP-IF-01", ruleById.get("DP-IF-01"), step, `Accept button is ${ratio.toFixed(1)}x larger than reject.`, [`Accept ${accept.width}x${accept.height}: ${accept.text}`, `Reject ${reject.width}x${reject.height}: ${reject.text}`]));
      const rejectMuted = reject.opacity < 0.7 || /rgba\(0,\s*0,\s*0,\s*0\)|transparent/i.test(reject.bgColor);
      const acceptVibrant = !/rgba\(0,\s*0,\s*0,\s*0\)|transparent/i.test(accept.bgColor);
      if (acceptVibrant && rejectMuted) findings.push(makeFinding("DP-IF-02", ruleById.get("DP-IF-02"), step, "Accept has stronger color treatment than reject.", [`Accept bg: ${accept.bgColor}`, `Reject bg: ${reject.bgColor}`]));
      if (reject.width < 24 || reject.height < 24) findings.push(makeFinding("DP-IF-04", ruleById.get("DP-IF-04"), step, `Reject/dismiss target is ${reject.width}x${reject.height}px.`, [reject.html]));
      if (reject.width < 24 || reject.height < 24) findings.push(makeFinding("DP-AX-04", ruleById.get("DP-AX-04"), step, `Reject target below 24x24px minimum.`, [reject.html]));
      if (reject.opacity < 0.6) findings.push(makeFinding("DP-AX-01", ruleById.get("DP-AX-01"), step, `Reject opacity is ${reject.opacity}.`, [reject.html]));
    }
  }
  for (const item of i.fakeDisabled || []) findings.push(makeFinding("DP-IF-05", ruleById.get("DP-IF-05"), step, `Clickable control appears disabled: "${item.text}"`, [item.html]));
  for (const item of i.animatedCtas || []) findings.push(makeFinding("DP-IF-06", ruleById.get("DP-IF-06"), step, `Animated pressure CTA: "${item.text}"`, [`Animation: ${item.animation}`, item.html]));
  if (i.shareAreaRatio > 0.25) findings.push(makeFinding("DP-PZ-02", ruleById.get("DP-PZ-02"), step, `Share controls occupy ${(i.shareAreaRatio * 100).toFixed(0)}% of main content area.`, []));
  const premium = (i.interactive || []).filter(item => /premium|pro|recommended|best value|popular/i.test(item.text));
  const basic = (i.interactive || []).filter(item => /basic|free|starter/i.test(item.text));
  if (premium.some(p => basic.some(b => p.area > b.area * 1.8))) {
    findings.push(makeFinding("DP-MD-01", ruleById.get("DP-MD-01"), step, "Premium/pro plan controls are substantially larger than basic/free controls.", premium.slice(0, 3).map(item => item.html)));
  }
  return findings;
}

function scanDeepCodePatterns(step) {
  const i = step.inspection || {};
  const findings = [];
  if ((i.trackingScripts || []).length) {
    findings.push(makeFinding("DP-SN-05", ruleById.get("DP-SN-05"), step, `${i.trackingScripts.length} tracking script(s) present while consent UI is visible.`, i.trackingScripts));
  }
  if ((i.countdowns || []).length && i.hasTimerScript) {
    findings.push(makeFinding("DP-SU-04", ruleById.get("DP-SU-04"), step, "Countdown exists alongside client-side timer code.", i.countdowns.map(item => item.text)));
  }
  const buried = (i.exitPoints || []).filter(item => item.html.split("<").length > 6);
  if (buried.length) findings.push(makeFinding("DP-OB-05", ruleById.get("DP-OB-05"), step, "Exit/cancel option appears deeply nested.", buried.map(item => item.html)));
  return findings;
}

function scanAccessibilityPatterns(step) {
  const i = step.inspection || {};
  const findings = [];
  for (const html of i.focusTrapCandidates || [])
    findings.push(makeFinding("DP-AX-02", ruleById.get("DP-AX-02"), step, "Dialog-like consent UI has focusable controls but no obvious close/dismiss control.", [html]));

  // #8 fix: Only flag genuine contradictions, not translations or accessibility expansions.
  for (const item of i.ariaMismatches || []) {
    const visible = item.text.toLowerCase().trim();
    const aria = item.ariaLabel.toLowerCase().trim();
    // Skip if one string contains the other (translation, expansion, abbreviation)
    if (aria.includes(visible) || visible.includes(aria)) continue;
    // Skip if the aria-label is a longer, more descriptive version of the visible label.
    // Strip common UI decoration words ("icon", "button", "logo", "image") from visible text
    // and check if the remaining core words appear in the aria-label.
    const decorationWords = new Set(["icon", "button", "logo", "image", "img", "svg", "link"]);
    const coreVisible = visible.split(/\s+/).filter(w => !decorationWords.has(w) && w.length > 2);
    if (coreVisible.length > 0 && coreVisible.every(w => aria.includes(w))) continue;
    // Skip if they share >=50% significant word overlap (same concept, different phrasing)
    const visibleWords = new Set(visible.split(/\s+/).filter(w => w.length > 2));
    const ariaWords = aria.split(/\s+/).filter(w => w.length > 2);
    if (visibleWords.size > 0) {
      const overlap = ariaWords.filter(w => visibleWords.has(w)).length;
      if (overlap / visibleWords.size >= 0.5) continue;
    }
    // Only flag if the mismatch is long enough to mislead (not single-word labels)
    if (visible.length < 4 || aria.length < 4) continue;
    findings.push(makeFinding("DP-AX-03", ruleById.get("DP-AX-03"), step, `Visible "${item.text}" vs aria-label "${item.ariaLabel}"`, [item.html]));
  }
  return findings;
}

function scanFlowPatterns(step) {
  const i = step.inspection || {};
  const findings = [];
  const entryCount = (i.entryPoints || []).length;
  const exitCount = (i.exitPoints || []).length;
  if (entryCount > 0 && exitCount === 0) {
    findings.push(makeFinding("DP-OB-04", ruleById.get("DP-OB-04"), step, `${entryCount} entry action(s), 0 visible exit action(s).`, [`Entry: ${(i.entryPoints || []).map(item => item.text).join(", ")}`]));
  }
  if ((i.confirmDialogs || []).length) {
    findings.push(makeFinding("DP-OB-03", ruleById.get("DP-OB-03"), step, `${i.confirmDialogs.length} confirmation dialog(s) detected in decline/cancel context.`, i.confirmDialogs));
  }
  return findings;
}

function makeFinding(id, rule, step, evidence, details = []) {
  return {
    id: `${id}-${step.index || 1}-${hash(`${evidence}${details.join("")}`)}`,
    ruleId: id,
    type: rule.label,
    category: rule.category,
    principle: rule.principle,
    severity: rule.severity,
    regulation: rule.regulation || [],
    detect: rule.detect,
    step: step.index || 1,
    evidence: humanizeDetail(evidence),
    details: details.filter(Boolean).map(humanizeDetail).filter(Boolean),
    why: rule.why,
    recommendation: rule.recommendation,
    screenshot: step.screenshot || "",
    pageUrl: step.url || ""
  };
}

// ---------------------------------------------------------------------------
// Mobile viewport pass (#10 fix)
// ---------------------------------------------------------------------------

async function runMobilePass(audit) {
  if (!process.env.GEMINI_API_KEY) {
    return {
      findings: [],
      meta: { enabled: false, status: "disabled", steps: 0, note: "Set GEMINI_API_KEY to enable mobile viewport analysis." }
    };
  }

  const journeySteps = audit.steps || [];
  if (!journeySteps.length) {
    return {
      findings: [],
      meta: { enabled: true, status: "skipped", steps: 0, note: "No desktop steps were captured, so the mobile pass had nothing to replay." }
    };
  }

  let browser;
  // Replay each desktop journey step's URL in a mobile viewport so the report
  // can show step N on desktop and mobile side by side. Consecutive steps that
  // share a URL (scrolls, in-place actions) reuse the previous capture.
  const mobileSteps = [];
  const dir = path.join(auditDir, audit.id);

  try {
    const { chromium } = await import("playwright");
    const executablePath = findSystemBrowser();
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      deviceScaleFactor: 3,
      isMobile: true,
      hasTouch: true,
      locale: "en-IN",
      userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
    });
    const page = await context.newPage();

    let lastUrl = null;
    let lastCapture = null;
    for (const step of journeySteps) {
      try {
        if (!step.url) continue;
        if (step.url === lastUrl && lastCapture) {
          step.mobileScreenshot = lastCapture.screenshot;
          continue;
        }
        await page.goto(step.url, { waitUntil: "domcontentloaded", timeout: 45_000 });
        await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});
        if (mobileSteps.length === 0) await handleInitialInterruptions(page);
        const filename = `mobile-step-${String(step.index).padStart(2, "0")}.png`;
        await page.screenshot({ path: path.join(dir, filename), fullPage: true });
        const text = await page.locator("body").innerText({ timeout: 5000 }).catch(() => "");
        const capture = {
          index: step.index,
          title: `Step ${step.index} on mobile — ${step.title}`,
          url: step.url,
          screenshot: `/audits/${audit.id}/${filename}`,
          text: text.slice(0, 20_000)
        };
        step.mobileScreenshot = capture.screenshot;
        mobileSteps.push(capture);
        lastUrl = step.url;
        lastCapture = capture;
      } catch (error) {
        // A single unreachable step should not sink the whole mobile pass.
        lastUrl = null;
        lastCapture = null;
      }
    }
    if (!mobileSteps.length) {
      return {
        findings: [],
        meta: { enabled: true, status: "failed", steps: 0, note: "Mobile pass failed: no journey step URL could be captured in the mobile viewport." }
      };
    }
  } catch (error) {
    return {
      findings: [],
      meta: { enabled: true, status: "failed", steps: 0, note: `Mobile pass failed: ${error.message}` }
    };
  } finally {
    if (browser) await browser.close().catch(() => {});
  }

  const findings = [];
  const failures = [];
  for (const step of mobileSteps) {
    try {
      const imagePath = path.join(auditDir, audit.id, path.basename(step.screenshot));
      const image = await fs.readFile(imagePath).catch(() => null);
      if (!image) continue;

      const inputText = [
        "You are auditing a full-page MOBILE website screenshot (390px wide, iPhone viewport) for dark patterns.",
        "Focus specifically on mobile-only issues: push notification prompts blocking content, app install banners, touch targets under 44x44px, consent buttons above the fold vs reject hidden below, sticky bars eating screen space, text too small to read.",
        "Return only JSON matching: {\"findings\":[{\"title\":\"\",\"category\":\"interface-interference|obstruction|sneaking|forced-action|nagging|scarcity-urgency|social-pressure|privacy-zuckering|confirmshaming|misdirection\",\"severity\":\"critical|high|medium|low\",\"evidence\":\"plain-language visual evidence\",\"why\":\"why this harms mobile users\",\"recommendation\":\"specific fix\",\"regulation\":[],\"principle\":\"informed-consent|symmetry-of-choice|transparency|user-autonomy|accessibility-clarity\",\"confidence\":\"high|medium|low\"}]}",
        "Do not repeat desktop findings. Only flag issues specific to or worse on mobile. Return empty findings array if nothing mobile-specific is found.",
        `Journey task: ${audit.task}`,
        `Step: ${step.title}`,
        `Page text: ${clip(step.text, 1200)}`
      ].join("\n");

      const data = await callGeminiApi({
        parts: [
          { text: inputText },
          { inline_data: { mime_type: "image/png", data: image.toString("base64") } }
        ],
        generationConfig: { maxOutputTokens: 1200 }
      });

      const text = extractResponseText(data);
      const parsed = parseJsonObject(text);
      const stepFindings = (parsed.findings || []).slice(0, 5).map((finding, index) => {
        const rule = {
          label: finding.title || "Mobile viewport dark-pattern finding",
          category: finding.category || "interface-interference",
          principle: finding.principle || "user-autonomy",
          severity: finding.severity || "medium",
          regulation: Array.isArray(finding.regulation) ? finding.regulation : [],
          detect: "ai-vision-mobile",
          why: finding.why || "This pattern may be more harmful on mobile due to limited screen space and touch interaction.",
          recommendation: finding.recommendation || "Test on real mobile devices and resize touch targets and consent controls to meet mobile UX standards."
        };
        return makeFinding(`MOB-${step.index}-${index + 1}`, rule, step, finding.evidence || rule.label, [
          `Viewport: 390×844 (iPhone mobile)`,
          `AI confidence: ${finding.confidence || "medium"}`,
          `Source: Gemini mobile viewport analysis`
        ]);
      });
      findings.push(...stepFindings);
    } catch (err) {
      failures.push(`Mobile step ${step.index}: ${err.message}`);
    }
  }

  return {
    findings,
    meta: {
      enabled: true,
      status: failures.length === mobileSteps.length ? "failed" : failures.length ? "partial" : "complete",
      steps: mobileSteps.length,
      note: failures.length ? failures.join(" ") : `Mobile viewport analysis complete (${mobileSteps.length} steps at 390×844).`
    }
  };
}

// ---------------------------------------------------------------------------

async function runVisionModelAudit(audit, steps) {
  if (!process.env.GEMINI_API_KEY) {
    return {
      findings: [],
      meta: {
        enabled: false,
        model: null,
        status: "disabled",
        note: "Set GEMINI_API_KEY to enable AI screenshot analysis."
      }
    };
  }

  const findings = [];
  const failures = [];
  for (const step of steps) {
    try {
      const stepFindings = await analyzeScreenshotWithVisionModel(audit, step);
      findings.push(...stepFindings);
    } catch (error) {
      failures.push(`Step ${step.index}: ${error.message}`);
    }
  }

  return {
    findings,
    meta: {
      enabled: true,
      model: defaultVisionModel,
      status: failures.length === steps.length && steps.length > 0 ? "failed" : failures.length ? "partial" : "complete",
      note: failures.length ? failures.join(" ") : "AI screenshot analysis completed."
    }
  };
}

async function analyzeScreenshotWithVisionModel(audit, step) {
  if (!step.screenshot?.endsWith(".png")) return [];
  const imagePath = path.join(auditDir, audit.id, path.basename(step.screenshot));
  const image = await fs.readFile(imagePath);
  const inputText = [
    "You are auditing a website screenshot for dark patterns.",
    "Return only JSON matching this schema: {\"findings\":[{\"title\":\"\",\"category\":\"interface-interference|obstruction|sneaking|forced-action|nagging|scarcity-urgency|social-pressure|privacy-zuckering|confirmshaming|misdirection\",\"severity\":\"critical|high|medium|low\",\"evidence\":\"plain-language visual evidence, no HTML\",\"why\":\"why this harms users\",\"recommendation\":\"specific fix\",\"regulation\":[\"EU-DSA\"],\"principle\":\"informed-consent|symmetry-of-choice|transparency|user-autonomy|accessibility-clarity\",\"confidence\":\"high|medium|low\"}]}",
    "Focus on visual evidence that DOM rules can miss: visual hierarchy, misleading emphasis, tiny dismiss controls, fake disabled states, obstructive modals, confusing visual grouping, FOMO widgets, privacy nudges, and choice asymmetry.",
    "Do not invent findings. If the screenshot is not enough, return an empty findings array.",
    `Journey task: ${audit.task}`,
    `Step: ${step.index} - ${step.title}. Action: ${step.action}`,
    `Visible text snapshot: ${clip(step.text, 1800)}`
  ].join("\n");

  const data = await callGeminiApi({
    parts: [
      { text: inputText },
      { inline_data: { mime_type: "image/png", data: image.toString("base64") } }
    ],
    generationConfig: { maxOutputTokens: 1800 }
  });
  if (!data) throw new Error("Empty response from Gemini API");
  const text = extractResponseText(data);
  const parsed = parseJsonObject(text);
  return (parsed.findings || []).slice(0, 6).map((finding, index) => {
    const rule = {
      label: finding.title || "AI visual dark-pattern finding",
      category: finding.category || "misdirection",
      principle: finding.principle || "transparency",
      severity: finding.severity || "medium",
      regulation: Array.isArray(finding.regulation) ? finding.regulation : [],
      detect: "ai-vision",
      why: finding.why || "The visual presentation may manipulate or obscure user choice.",
      recommendation: finding.recommendation || "Revise the interface so user choices are clear, balanced, and reversible."
    };
    return makeFinding(`AI-VIS-${index + 1}`, rule, step, finding.evidence || rule.label, [
      `AI confidence: ${finding.confidence || "medium"}`,
      "Source: Gemini vision analysis of the screenshot",
      "⚠ AI disclaimer: This finding was generated by a single LLM pass and may not reproduce on re-run. Verify manually before including in a client deliverable."
    ]);
  });
}

// ---------------------------------------------------------------------------
// Shared Gemini API caller with retry + exponential backoff
// ---------------------------------------------------------------------------

async function callGeminiApi({ parts, generationConfig }, maxRetries = 3) {
  const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${defaultVisionModel}:generateContent?key=${process.env.GEMINI_API_KEY}`;
  let waitMs = 5000;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const response = await fetch(geminiUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        contents: [{ parts }],
        generationConfig
      })
    });

    const data = await response.json().catch(() => ({}));

    if (response.ok) return data;

    const msg = data.error?.message || "";
    const isQuota = response.status === 429 || /quota|rate.?limit|resource.?exhausted/i.test(msg);

    if (isQuota && attempt < maxRetries) {
      // Parse suggested retry delay from error message e.g. "retry in 10.9s"
      const suggested = msg.match(/retry in ([\d.]+)s/i);
      const delay = suggested ? Math.ceil(Number(suggested[1]) * 1000) + 500 : waitMs;
      console.log(`[Gemini] Rate limited. Waiting ${Math.round(delay / 1000)}s before retry ${attempt + 1}/${maxRetries}...`);
      await new Promise(resolve => setTimeout(resolve, delay));
      waitMs = Math.min(waitMs * 2, 30000); // cap at 30s
      continue;
    }

    throw new Error(msg || `Gemini API returned ${response.status}`);
  }
}

function extractResponseText(data) {
  // Gemini response: candidates[].content.parts[].text
  const chunks = [];
  for (const candidate of data.candidates || []) {
    for (const part of candidate.content?.parts || []) {
      if (part.text) chunks.push(part.text);
    }
  }
  return chunks.join("\n");
}

function parseJsonObject(text) {
  const cleaned = String(text || "").replace(/^```json\s*/i, "").replace(/```$/i, "").trim();
  try {
    return JSON.parse(cleaned);
  } catch {
    const match = cleaned.match(/\{[\s\S]*\}/);
    return match ? JSON.parse(match[0]) : { findings: [] };
  }
}

function dedupeFindings(findings) {
  // #7 fix: Deduplicate cross-step by ruleId + normalised evidence (ignoring which step it came from).
  // Same issue found on 5 pages now appears once, with the most severe/earliest instance kept.
  //
  // AI-vision findings use a per-step positional ruleId (AI-VIS-1, AI-VIS-2…) that differs
  // across steps even when Gemini sees the same pattern. For those, key on category + evidence
  // so the same visual issue flagged on multiple steps collapses into one finding.
  const seen = new Map();
  for (const finding of findings) {
    // Normalise evidence: strip numbers and whitespace for fuzzy matching
    const normEvidence = finding.evidence.replace(/\d+/g, "N").replace(/\s+/g, " ").trim().slice(0, 100);
    const key = finding.detect === "ai-vision" || finding.detect === "ai-vision-mobile"
      ? `ai:${finding.category}:${normEvidence}`
      : `${finding.ruleId}:${normEvidence}`;
    if (!seen.has(key)) {
      seen.set(key, { ...finding, repeatedOnSteps: [finding.step] });
    } else {
      const existing = seen.get(key);
      existing.repeatedOnSteps.push(finding.step);
      // Upgrade to higher severity if later occurrence is worse
      if ((severityWeights[finding.severity] || 0) > (severityWeights[existing.severity] || 0)) {
        seen.set(key, { ...finding, repeatedOnSteps: existing.repeatedOnSteps });
      }
    }
  }
  return [...seen.values()];
}

// #12 fix: Regulatory risk summary — groups findings by regulation with severity breakdown
function buildRegulatorySummary(findings) {
  const summary = {};
  for (const finding of findings) {
    for (const reg of finding.regulation || []) {
      if (!summary[reg]) summary[reg] = { total: 0, critical: 0, high: 0, medium: 0, low: 0, rules: new Set() };
      summary[reg].total++;
      summary[reg][finding.severity] = (summary[reg][finding.severity] || 0) + 1;
      summary[reg].rules.add(finding.ruleId);
    }
  }
  return Object.fromEntries(Object.entries(summary).map(([reg, data]) => [
    reg, { ...data, rules: [...data.rules] }
  ]));
}

function buildScores(findings, pagesScanned, completeness = {}) {
  const principles = ["informed-consent", "symmetry-of-choice", "transparency", "user-autonomy", "accessibility-clarity"];
  const principleScores = Object.fromEntries(principles.map(principle => [principle, 100]));
  const categoryBreakdown = {};
  const findingsBySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const regulatoryRisks = new Set();

  for (const finding of findings) {
    categoryBreakdown[finding.category] = (categoryBreakdown[finding.category] || 0) + 1;
    findingsBySeverity[finding.severity] = (findingsBySeverity[finding.severity] || 0) + 1;
    for (const regulation of finding.regulation || []) regulatoryRisks.add(regulation);
  }

  for (const principle of principles) {
    const deduction = findings
      .filter(finding => finding.principle === principle)
      .reduce((sum, finding) => sum + (severityWeights[finding.severity] || 1), 0);
    principleScores[principle] = Math.max(0, Math.round(100 - deduction));
  }

  const totalWeight = principles.reduce((sum, principle) => sum + principleWeights[principle], 0);
  const ethicsScore = Math.round(principles.reduce((sum, principle) => sum + principleScores[principle] * principleWeights[principle], 0) / totalWeight);
  const consentIntegrity = Math.round(principleScores["informed-consent"] * 0.6 + principleScores["symmetry-of-choice"] * 0.4);
  const choiceSymmetryFindings = findings.filter(finding => finding.principle === "symmetry-of-choice").length;
  const choiceSymmetry = Math.max(0, 100 - choiceSymmetryFindings * 20);
  const manipulationFindings = findings.filter(finding => ["scarcity-urgency", "social-pressure", "confirmshaming", "nagging"].includes(finding.category)).length;
  const manipulationIndex = Math.min(100, manipulationFindings * 15);

  // --- Score reliability (#5 fix) ---
  // A score computed from partial data is misleading. Track what failed and warn.
  const scoreCaveats = [];
  const hasErrors = (completeness.errors || []).length > 0;
  const journeyComplete = completeness.journeyComplete !== false;
  const visionComplete = completeness.visionComplete !== false;
  const mobileComplete = completeness.mobileComplete !== false;

  if (!journeyComplete)
    scoreCaveats.push("Journey was incomplete or blocked — pages the auditor could not reach were not evaluated. The Trust Score excludes those pages entirely.");
  if (!visionComplete)
    scoreCaveats.push("AI vision analysis failed on one or more steps — visual dark patterns may be under-reported, inflating the score.");
  if (!mobileComplete)
    scoreCaveats.push("Mobile viewport pass was incomplete — mobile-specific dark patterns may be missed.");
  if (hasErrors)
    scoreCaveats.push(`${completeness.errors.length} error(s) occurred during the audit — affected pillars were excluded from scoring, which may inflate the Trust Score.`);

  const failedPillars = [!journeyComplete, !visionComplete, !mobileComplete, hasErrors].filter(Boolean).length;
  const scoreReliability = failedPillars === 0 ? "full" : failedPillars <= 1 ? "partial" : "unreliable";

  return {
    ethicsScore,
    consentIntegrity,
    choiceSymmetry,
    manipulationIndex,
    principleScores,
    categoryBreakdown,
    findingsBySeverity,
    regulatoryRisks: [...regulatoryRisks],
    pagesScanned,
    scoreReliability,
    scoreCaveats
  };
}

function hash(value) {
  let output = 0;
  for (let i = 0; i < value.length; i += 1) output = (output * 31 + value.charCodeAt(i)) >>> 0;
  return output.toString(16);
}

function humanizeDetail(value) {
  const text = stripHtml(String(value || ""))
    .replace(/\bstyle="[^"]*"/gi, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!text) return "";
  return clip(text);
}

function stripHtml(value) {
  return value
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&quot;/g, "\"")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">");
}

function clip(value, length = 260) {
  return String(value || "").replace(/\s+/g, " ").trim().slice(0, length);
}

async function serveStatic(req, res, pathname) {
  const decoded = decodeURIComponent(pathname);
  const base = decoded.startsWith("/audits/") ? auditDir : publicDir;
  const relative = decoded.startsWith("/audits/") ? decoded.replace(/^\/audits\//, "") : decoded === "/" ? "index.html" : decoded.slice(1);
  const file = path.normalize(path.join(base, relative));
  if (!file.startsWith(base)) return sendText(res, 403, "Forbidden");

  try {
    const data = await fs.readFile(file);
    const ext = path.extname(file).toLowerCase();
    const type = {
      ".html": "text/html; charset=utf-8",
      ".css": "text/css; charset=utf-8",
      ".js": "text/javascript; charset=utf-8",
      ".png": "image/png",
      ".svg": "image/svg+xml; charset=utf-8"
    }[ext] || "application/octet-stream";
    res.writeHead(200, { "content-type": type });
    res.end(data);
  } catch {
    sendText(res, 404, "Not found");
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  try {
    if (req.method === "POST" && url.pathname === "/api/audits") {
      const body = await parseBody(req);
      const audit = createAudit(normalizeUrl(body.url), body.task);
      return sendJson(res, 202, audit);
    }

    if (req.method === "GET" && url.pathname.startsWith("/api/audits/")) {
      const id = url.pathname.split("/").pop();
      const audit = audits.get(id);
      if (!audit) return sendJson(res, 404, { error: "Audit not found." });
      return sendJson(res, 200, audit);
    }

    if (req.method === "GET") return serveStatic(req, res, url.pathname);
    sendJson(res, 405, { error: "Method not allowed." });
  } catch (error) {
    sendJson(res, 400, { error: error.message });
  }
});

server.on("error", error => {
  if (error.code === "EADDRINUSE") {
    console.error(`Port ${port} is already in use. Try: PORT=4174 npm start`);
  } else if (error.code === "EPERM" || error.code === "EACCES") {
    console.error(`Cannot bind to ${host}:${port}. Try a different port: PORT=4174 npm start`);
  } else {
    console.error(error);
  }
  process.exit(1);
});

server.listen(port, host, () => {
  console.log(`Dark Pattern Journey Auditor running at http://${host}:${port}`);
});
