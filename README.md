# Local Shield — Privacy-First Phishing & Scam Defense (MV3)

A lightweight, **100% local-first** Chrome extension (Manifest V3) built with plain HTML, CSS, and vanilla JavaScript. It helps protect everyday users from phishing websites and scam emails in Gmail — with **zero external API calls, zero telemetry, and zero uploads** of browsing history or email content.

---

## Privacy Guarantees

- **Zero external network requests**: Every URL, sender, link, and text check runs inside your browser using the local engine (`engine/detector.js`) and local blocklist (`data/blocklist.json`).
- **No analytics or tracking**: No cookies, no unique user IDs, no remote logging.
- **Local-only storage**: Settings, cached blocklist, and any **"Report Scam / False Positive"** entries are saved strictly inside `chrome.storage.local` on your device.
- **Quiet by default**: Genuine sites and emails show no banners, no popups, and no toolbar badges.

---

## Project Structure

```text
phishing-ext/
├── manifest.json                 # Manifest V3 config (minimal permissions)
├── icons/                        # Shield toolbar & extension icons (16/48/128 PNG)
├── background/
│   └── service-worker.js         # Navigation checks, local blocklist cache, message routing
├── content/
│   ├── content-script.js         # Gmail & web page inspector + top warning banner logic
│   └── banner.css                # Calm, accessible top warning banner styles
├── engine/
│   ├── detector.js               # Client-side phishing & scam detection engine
│   └── blocklist-sync.js         # Remote blocklist validator, merger & anonymous sync helper
├── data/
│   └── blocklist.json            # Starter local blocklist, brands, TLDs & scam indicators
├── popup/
│   ├── popup.html                # Clean status popup, privacy badge & local report form
│   ├── popup.css                 # Responsive popup styling
│   └── popup.js                  # Popup state, toggles & local report log handling
├── tests/
│   ├── detector.test.js          # Zero-dependency Node.js test suite
│   └── test-cases.json           # Sample safe URLs, lookalikes & email scam scenarios
└── README.md
```

---

## Permissions Explained

Local Shield requests only the minimal Manifest V3 permissions needed to inspect pages locally:

| Permission | Why it is needed |
| --- | --- |
| `activeTab` | Lets the popup display the safety status of the tab you currently have open. |
| `alarms` | Schedules an optional 12-hour anonymous background check for a public static remote blocklist feed. |
| `storage` | Saves your local settings, cached `data/blocklist.json`, sync status, and local scam/false-positive reports on your device. |
| `tabs` | Updates the extension icon badge and checks tab URL changes in real time. |
| `webNavigation` | Runs the local URL risk detector as soon as a main-frame page begins loading. |
| `http://*/*`, `https://*/*` | Allows the content script to inspect Gmail (`mail.google.com`) and regular websites for lookalike links, sender impersonation, and scam cues (and fetch an optional public HTTPS blocklist feed) — without accessing `chrome://`, `file://`, or other browser system pages. |

---

## Setup: Load Unpacked in Chrome

1. Open Google Chrome (or any Chromium browser such as Edge or Brave).
2. Navigate to **`chrome://extensions`**.
3. Turn on **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked**.
5. Select the `phishing-ext` project folder (the folder containing `manifest.json`).
6. Pin **Local Shield** from the extensions puzzle-piece menu so you can easily view tab status, settings, and your local report log.

---

## How It Works

### 1. Local Detection Engine (`engine/detector.js`)
Evaluates URLs, email senders, links, and message/page text entirely on-device and returns:

```js
{
  level: "safe" | "suspicious" | "high",
  score: 0..100,
  reasons: string[],            // Plain, everyday language explanations
  details: {
    lookalikeMatch: { brand, officialDomain, candidateDomain, editDistance, similarity, matchType } | null,
    sensitivityMode: "low" | "balanced" | "strict" | "custom",
    bannerTrigger: "suspicious" | "high",
    shouldShowBanner: boolean,
    ...
  },
  suggestedOfficialSite: { name, url } | null
}
```

Checks include:
- **Normalized Levenshtein lookalike & homoglyph detection**: Normalizes candidate and official domains (lowercase, strips leading `www.` and trailing dots, extracts registrable domain), skips exact official domains and subdomains safely, detects Punycode (`xn--`), mixed Unicode scripts (e.g., Cyrillic `а` inside `pаypal.com`), digit/letter swaps (`paypa1.com`, `arnazon.com`), hyphenated spoofs (`pay-pal.com`), and Levenshtein edit distance (default 1–2 for standard-length domains, guarded against short-domain false positives).
- **Misleading subdomains & URL tricks**: Flags `paypal.com.evil.net`, `@` credential hiding, raw IP URLs, unusual ports, and unencrypted HTTP on login/payment paths.
- **Link mismatch detection**: Compares visible link text domains (e.g., `usps.com/track`) against actual `href` destinations (unwrapping Gmail's `google.com/url?q=...` redirects locally), and flags URL shorteners.
- **Local & remote blocklist rules**: Matches against `data/blocklist.json` (plus optional synced public static blocklist additions).
- **Social-engineering heuristics**: Spots urgent time pressure, account suspension claims, OTP/password requests, fake KYC/PAN/utility-disconnection notices, courier fees, prize lures, and gift-card/crypto payment requests.

### 2. Scheduled Remote Blocklist Sync (`engine/blocklist-sync.js` & `background/service-worker.js`)
- Uses `chrome.alarms` (`pg_remote_blocklist_sync`) to check every **12 hours** (plus a non-blocking startup/install check if the cache is stale).
- Performs a strictly **anonymous HTTP GET** (`credentials: "omit"`, `referrerPolicy: "no-referrer"`, `cache: "no-store"`) — zero cookies, zero user IDs, zero browsing data sent.
- Default endpoint (`DEFAULT_REMOTE_BLOCKLIST_URL` in `engine/blocklist-sync.js`) is empty by default so fresh installs run cleanly on the bundled `data/blocklist.json`. To enable automatic updates, point it to a trusted public HTTPS static JSON file or set `pg_remote_blocklist_url` in `chrome.storage.local`.
- Validates the remote JSON schema (`version`/`updatedAt`, domain/keyword/TLD/brand/pattern arrays, compilable regexes), merges valid entries with `data/blocklist.json`, and persists sync metadata (`status`: `"up-to-date" | "fallback" | "error"`, `lastFetchedAt`, `error`) in `pg_blocklist_meta`.
- Gracefully falls back to the bundled list if offline, timed out, or validation fails.
- Click **Sync blocklist now** in the popup footer to trigger a manual refresh at any time.

### 3. Gmail & Browser-Wide Workflow
- **Web pages**: The service worker runs `analyzeUrl()` on `webNavigation.onBeforeNavigate` and `onCommitted`. The content script then checks DOM links, page text, and password forms, showing a calm top banner only if the active banner trigger allows it.
- **Gmail (`mail.google.com`)**: A debounced `MutationObserver` watches for opened emails and inspects the visible sender display name/email, subject line, links, and message text. When you go back to your inbox or open a genuine email, the banner stays completely hidden.
- **Live sensitivity updates**: Changes made in the popup propagate immediately via `chrome.storage.onChanged` to both the service worker badge logic and open tabs.
- **One-click banner actions**:
  - **Verify Official Site**: Opens the matched brand's verified official website in a new tab (or shows a safe tip to type the address manually).
  - **Report Scam / False Positive**: Opens a compact inline drawer to save feedback locally in `chrome.storage.local`.
  - **Ignore / Dismiss**: Hides the warning for that specific page or email during the current tab visit.

### 4. Popup UI & Custom Sensitivity (`popup/`)
- **100% Local** privacy badge and current tab safety status (with lookalike match details when detected).
- Four **Alert sensitivity** modes:
  - **Low**: Fewer alerts — only strong lookalikes and clear scam cues.
  - **Balanced** *(default)*: Catches common lookalikes and scam cues while staying quiet on genuine sites.
  - **Strict**: Warns earlier on subtle wording, urgent cues, and close lookalikes.
  - **Custom**: Reveals fine-grained controls for:
    1. **Max lookalike edit distance** (`1`, `2`, or `3`)
    2. **Urgency cue threshold** (`Low` alert sooner / `Medium` / `High` strong cues only)
    3. **Show top banner for** (`Suspicious + High` or `High risk only`)
- Optional **Family Alert** placeholder toggle (**disabled by default**, stored locally only — sends no external alerts or messages).
- One-click **Report Scam / False Positive** form and collapsible local report log viewer.
- Footer showing active blocklist version/counts, sync status pill (`Up-to-date` / `Local fallback` / `Error`), last sync time, and **Sync blocklist now**.

---

## Verifying the Detection Engine

### Automated Local Test Suite
Run the included zero-dependency test suite with Node.js:

```bash
node tests/detector.test.js
```

It tests:
- Genuine safe URLs (`paypal.com`, `mail.google.com`, `onlinesbi.sbi`, `hdfcbank.com`, `amazon.in`, `chase.com`, `github.com`, etc.)
- Lookalikes & homoglyphs (`pаypal.com`, `xn--pple-43d.com`, `paypa1.com`, `arnazon.com`, `micorsoft.com`, `amazn.com`, `pay-pal.com`) with structured `lookalikeMatch` metadata (`brand`, `officialDomain`, `editDistance`, `similarity`, `matchType`)
- Misleading subdomains, `@` tricks, raw IP login URLs, blocklisted domains, and short-domain false-positive guards
- Gmail/email scam scenarios (India KYC/PAN warning, electricity cutoff scam, USPS redelivery fee, IRS gift-card lure, link text mismatch)
- All four sensitivity modes (`low`, `balanced`, `strict`, `custom`) including `maxEditDistance`, `urgencyThreshold`, and `bannerTrigger`
- Remote blocklist fetch success (verifying anonymous GET options), invalid JSON / bad schema rejection, offline fallback, and HTTPS URL validation

### Sample Manual Checks
You can inspect the full set of sample URLs and email snippets in [`tests/test-cases.json`](tests/test-cases.json) — including safe domains, lookalikes, regional KYC/utility scam text, and link-mismatch examples.
