# GuardRail — Web Security Scanner

> **Real-time front-end security auditing for any webpage.** One click reveals vulnerabilities most developers never check — XSS vectors, exposed secrets, insecure forms, missing SRI, open redirects, and more.

![GuardRail Banner](https://img.shields.io/badge/GuardRail-v1.0-00c896?style=for-the-badge&logo=shield&logoColor=white)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-blue?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## What It Does

GuardRail is a Chrome extension that performs an **instant, passive security audit** of any page you're viewing. It injects a scanner into the live page context and checks for 12 vulnerability classes aligned with the **OWASP Top 10**, returning actionable findings with severity levels and specific remediation steps — all without sending any data to external servers.

**No API calls. No data collection. Everything runs locally in your browser.**

---

## Security Checks

| # | Check | Severity | What It Detects |
|---|-------|----------|-----------------|
| 1 | **Unencrypted HTTP** | 🔴 Critical | Page served over HTTP — all traffic is plaintext |
| 2 | **Password fields over HTTP** | 🔴 Critical | Login forms on HTTP pages expose credentials |
| 3 | **Exposed API Keys / Secrets** | 🔴 Critical | Stripe live keys, AWS AKIAs, GitHub tokens, Google API keys, Slack tokens, private keys in page source |
| 4 | **Open Redirect in URL** | 🟠 High | Query params (`?redirect=`, `?next=`, `?url=`) with absolute URLs enabling phishing redirects |
| 5 | **Forms submitting to HTTP** | 🟠 High | Form `action` attributes resolving to HTTP endpoints |
| 6 | **Mixed Content** | 🟠 High | HTTP resources on HTTPS pages (scripts, iframes, images, audio) |
| 7 | **Dangerous JS Patterns** | 🟠 High | `eval()`, `.innerHTML =`, `document.write()`, string-based `setTimeout`/`setInterval` in inline scripts |
| 8 | **Missing SRI on CDN Resources** | 🟡 Medium | External scripts/stylesheets from CDNs without `integrity` attribute |
| 9 | **Unsandboxed External Iframes** | 🟡 Medium | Cross-origin iframes without a `sandbox` attribute |
| 10 | **No Content-Security-Policy** | 🟡 Medium | Missing CSP meta tag — no script source restrictions |
| 11 | **Missing Security Meta Tags** | 🔵 Low | No `X-Content-Type-Options` or `Referrer-Policy` |
| 12 | **Clickjacking Exposure** | 🔵 Low | No `X-Frame-Options` meta tag on HTTPS pages |
| 13 | **Sensitive Autocomplete** | 🔵 Low | Password/CVV/card fields with autocomplete enabled |

---

## Installation

### Load Unpacked (Developer Mode)

1. Clone or download this repository:
   ```bash
   git clone https://github.com/Montech-stack/guardrail-extension.git
   ```

2. Open Chrome and navigate to `chrome://extensions`

3. Enable **Developer mode** (toggle in the top-right corner)

4. Click **Load unpacked** and select the `guardrail-extension` folder

5. The GuardRail shield icon will appear in your Chrome toolbar

> **Tip:** Pin it from the extensions menu (puzzle icon) for quick access.

---

## Usage

1. Navigate to any website you want to audit
2. Click the **GuardRail shield icon** in your toolbar
3. Click **Scan Page**
4. Review findings by severity — click any finding to expand its description and fix

**Results are color-coded:**
- 🔴 **Critical** — Immediate risk, fix before deploying
- 🟠 **High** — Significant vulnerability, fix soon
- 🟡 **Medium** — Security weakness, fix in next sprint
- 🔵 **Low** — Best practice violation, fix when possible
- ✅ **Clean** — No issues detected

---

## Project Structure

```
guardrail-extension/
├── manifest.json       # Manifest V3 config — permissions: activeTab, scripting
├── popup.html          # Extension popup UI (4 states: idle/loading/results/clean)
├── popup.css           # Dark theme styles, severity badges, animated spinner
├── popup.js            # Popup orchestration — injects scanner, renders findings
├── scanner.js          # Core engine — all 12+ security checks run in page context
├── icons/
│   ├── icon16.png      # Toolbar icon (16×16)
│   ├── icon48.png      # Extensions page icon (48×48)
│   └── icon128.png     # Chrome Web Store icon (128×128)
└── README.md
```

---

## Architecture

```
┌──────────────────────────────────────────────────────┐
│                     Chrome Browser                   │
│                                                      │
│  ┌─────────────┐        ┌──────────────────────────┐ │
│  │   popup.js  │──────▶ │  chrome.scripting         │ │
│  │  (Extension │  injects│  .executeScript()        │ │
│  │   context)  │        │                          │ │
│  └─────────────┘        │  ┌────────────────────┐  │ │
│         │               │  │    scanner.js       │  │ │
│         │ findings[]    │  │  (Page context —    │  │ │
│         │◀──────────────│  │  reads live DOM,    │  │ │
│         │               │  │  scripts, iframes)  │  │ │
│  ┌──────▼──────┐        │  └────────────────────┘  │ │
│  │  popup.html │        └──────────────────────────┘ │
│  │  Renders UI │                                      │
│  └─────────────┘                                      │
└──────────────────────────────────────────────────────┘
```

**Key design decisions:**

- **Manifest V3** — Uses `chrome.scripting.executeScript` with `files` (not `func`) to inject `scanner.js` into the page context. This gives the scanner full read access to the live DOM, inline scripts, and document structure.
- **No background service worker** — Scans are on-demand only. Zero idle CPU/memory usage.
- **No remote calls** — The entire scan runs inside the user's browser. No telemetry, no data exfiltration.
- **Return value pattern** — `scanner.js` is a self-invoking function (IIFE) that `return`s the findings array, which `chrome.scripting.executeScript` captures as `result`.

---

## Permissions Explained

| Permission | Why It's Required |
|------------|-------------------|
| `activeTab` | Access the URL and tab metadata of the current tab |
| `scripting` | Inject `scanner.js` into the live page to read the DOM |

No `host_permissions` are requested. GuardRail only activates when you explicitly click **Scan Page**.

---

## How the Scanner Works

`scanner.js` runs as an **IIFE inside the page context** — it has access to `window`, `document`, `location`, and all live DOM nodes.

### Secret Detection
Uses regex patterns against `document.documentElement.innerHTML` to detect common leaked credential patterns:
```
sk_live_[A-Za-z0-9]{20,}    →  Stripe live key
AKIA[A-Z0-9]{16}             →  AWS Access Key ID
ghp_[A-Za-z0-9]{36}         →  GitHub PAT
AIza[A-Za-z0-9_-]{35}       →  Google API key
xox[baprs]-...               →  Slack token
-----BEGIN PRIVATE KEY-----  →  RSA/EC private key
```

### XSS Vector Detection
Scans all inline `<script>` tags for dangerous patterns:
```
eval(...)              →  Arbitrary code execution
element.innerHTML =    →  DOM XSS sink
document.write(...)    →  Document rewriting
setTimeout("string")   →  String-evaluated timers
```

### SRI Check
Queries all `<script src="...">` and `<link rel="stylesheet" href="...">` nodes from known CDN domains, checking for the presence of the `integrity` attribute.

---

## Development

### Making Changes

All scanner logic lives in `scanner.js` — add new checks as additional IIFE blocks:

```js
// Check N: Your new check
const risky = Array.from(document.querySelectorAll('your-selector'))
  .filter(el => /* condition */);
if (risky.length > 0) {
  add('high', 'Title', 'Description of the vulnerability.', 'How to fix it.');
}
```

`add(severity, title, description, fix)` — severity must be one of: `critical`, `high`, `medium`, `low`.

### Testing on Local Pages

When testing on `http://localhost`, you may need to enable extension access to localhost URLs in `chrome://extensions` → Details → **Allow on all sites** (or use `http://localhost` explicitly in `host_permissions`).

---

## Roadmap

- [ ] **Export report** — Save findings as JSON or PDF
- [ ] **Badge counter** — Show finding count on the toolbar icon
- [ ] **Page history** — Compare scans across sessions to track remediation
- [ ] **DOM mutation observer** — Re-scan on SPA route changes
- [ ] **Header inspection** — Read actual HTTP response headers via webRequest API
- [ ] **Cookie security audit** — Check HttpOnly, Secure, SameSite flags
- [ ] **localStorage/sessionStorage audit** — Detect sensitive data stored client-side
- [ ] **Chrome Web Store listing**

---

## Related: GuardRail for Node.js

This extension is part of the **GuardRail** security toolchain. The companion package — `guardrail` on npm — is a Node.js security middleware that enforces 30+ OWASP-aligned rules at the server level:

```bash
npm install guardrail
```

```js
const guardrail = require('guardrail');
app.use(guardrail());
```

---

## License

MIT © [Montech Innovations](https://github.com/Montech-stack)

---

## Author

Built by **Michael** at [MONTECH Innovations](https://github.com/Montech-stack).

> *"Security should be automatic, not an afterthought."*
