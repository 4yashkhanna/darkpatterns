# Dark Pattern Journey Auditor

A local web app for task-based dark-pattern audits. You provide a website URL and a user task; the app creates a journey report with screenshots, extracted page text, dark-pattern findings, and remediation notes.

## Run

```bash
npm start
```

Open `http://localhost:4173`.

## Live browser capture

The app is dependency-light by default. For real website screenshots, install Playwright:

```bash
npm install
npx playwright install chromium
```

Without Playwright or a launchable Chrome/Chromium browser, the app marks the journey as blocked and does not generate representative or fake screenshots.

## AI visual analysis

Set a Gemini API key to enable Gemini-guided navigation, screenshot-level vision analysis, and the mobile viewport pass:

```bash
GEMINI_API_KEY=your_key npm start
```

The default vision model is `gemini-3.1-flash-lite`. Override it with:

```bash
GEMINI_VISION_MODEL=gemini-3.1-pro GEMINI_API_KEY=your_key npm start
```

If no key is set, the app clearly marks AI vision as disabled and uses only deterministic DOM, text, visual-geometry, accessibility, deep-code, and flow heuristics.

## Scope

- Captures a task-oriented journey from a URL.
- Marks journey integrity as complete, partial, or blocked. If the task cannot proceed because of login, unclear navigation, missing search, or a conversion boundary, the report says so instead of inventing screenshots.
- Treats login prompts as soft by default: dismissable login popups are closed (✕, "skip", "not now", "continue as guest") and the journey continues without signing in. Only an undismissable hard login wall blocks the journey.
- Stops before payment, order confirmation, or irreversible account actions.
- Flags 30+ KPMG-style dark-pattern rules across interface interference, obstruction, sneaking, forced action, nagging, scarcity/urgency, social pressure, privacy zuckering, confirmshaming, misdirection, and accessibility cross-mapping.
- Supports `critical`, `high`, `medium`, and `low` severity.
- Adds regulation tags, ethical principle tags, ethics score, consent integrity, choice symmetry, and manipulation index.
- Runs text, DOM, visual heuristic, deep-code, accessibility, and interaction-flow scans for every captured journey step.
- Replays every journey step in a 390×844 mobile viewport and lets you switch the report between Desktop and Mobile tabs to compare each step across viewports, with mobile-specific findings mapped to their step.
- Stores only real captured screenshots in `audits/<audit-id>/`.

## Next steps

- Add secure test-account/session handoff for authenticated journeys.
- Persist audits in a database instead of memory.
- Add task planning with an LLM browser agent for more reliable multi-step journeys.
- Export reports to PDF or DOCX for design review.
