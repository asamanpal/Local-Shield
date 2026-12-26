/**
 * Local Shield — Zero-Dependency Detection & Blocklist Sync Test Suite
 * Run with: node tests/detector.test.js
 */
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const detector = require("../engine/detector.js");
const blocklistSync = require("../engine/blocklist-sync.js");
const storage = require("../engine/storage.js");
const blocklist = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../data/blocklist.json"), "utf8")
);
const testCases = JSON.parse(
  fs.readFileSync(path.join(__dirname, "test-cases.json"), "utf8")
);

const LEVEL_RANK = { safe: 0, suspicious: 1, high: 2 };
const JARGON_TERMS = ["levenshtein", "regex", "heuristic", "etld+1", "entropy", "vector"];

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(`        ${err.message}`);
  }
}

function assertValidResultShape(result) {
  assert.ok(result && typeof result === "object", "Result must be an object");
  assert.ok(["safe", "suspicious", "high"].includes(result.level), `Invalid level: ${result.level}`);
  assert.ok(Array.isArray(result.reasons), "reasons must be an array");
  assert.ok(result.details && typeof result.details === "object", "details must be an object");
  for (const r of result.reasons) {
    assert.strictEqual(typeof r, "string", "Each reason must be a string");
    const lower = r.toLowerCase();
    for (const term of JARGON_TERMS) {
      assert.ok(!lower.includes(term), `Reason contains technical jargon "${term}": ${r}`);
    }
  }
}

(async function runAll() {
  console.log("\n1. Safe URLs (should remain quiet)");
  for (const url of testCases.safeUrls) {
    await check(`safe URL: ${url}`, () => {
      const res = detector.analyzeUrl(url, blocklist);
      assertValidResultShape(res);
      assert.strictEqual(res.level, "safe", `Expected safe for ${url}, got ${res.level} (${res.score}) reasons=${JSON.stringify(res.reasons)}`);
      assert.strictEqual(res.details.lookalikeMatch, null, `Expected no lookalikeMatch on official/safe URL ${url}`);
    });
  }

  console.log("\n2. Risky, Lookalike, Homoglyph & Blocklisted URLs");
  for (const tc of testCases.riskyUrls) {
    await check(`${tc.note}: ${tc.url}`, () => {
      const res = detector.analyzeUrl(tc.url, blocklist);
      assertValidResultShape(res);
      assert.ok(
        LEVEL_RANK[res.level] >= LEVEL_RANK[tc.expectedMinLevel],
        `Expected >= ${tc.expectedMinLevel} for ${tc.url}, got ${res.level} (score=${res.score}) reasons=${JSON.stringify(res.reasons)}`
      );
      assert.ok(res.reasons.length >= 1, `Expected plain-language reasons for ${tc.url}`);
    });
  }

  console.log("\n3. Gmail / Email Scam & Mismatch Scenarios");
  for (const tc of testCases.emailScenarios) {
    await check(`${tc.name}`, () => {
      const res = detector.analyze(tc.context, blocklist);
      assertValidResultShape(res);
      assert.strictEqual(
        res.level,
        tc.expectedLevel,
        `Expected ${tc.expectedLevel} for "${tc.name}", got ${res.level} (score=${res.score}) reasons=${JSON.stringify(res.reasons)}`
      );
    });
  }

  console.log("\n4. Web Page False-Positive Resilience & Helpers");
  await check("Official bank security guide page stays quiet", () => {
    const res = detector.analyze(
      {
        mode: "page",
        url: "https://www.hdfcbank.com/security/stay-safe",
        title: "How to spot phishing scams",
        text: "Beware of fake KYC expire messages, OTP requests, account suspension threats, and urgent electricity disconnect alerts.",
        links: [{ text: "NetBanking", href: "https://www.hdfcbank.com/netbanking" }],
        hasPasswordField: false
      },
      blocklist
    );
    assertValidResultShape(res);
    assert.strictEqual(res.level, "safe");
  });

  await check("Neutral blog article mentioning account stays quiet", () => {
    const res = detector.analyze(
      {
        mode: "page",
        url: "https://tech-notes.example.org/post/tips",
        title: "Organizing your digital life",
        text: "Make sure you keep your password manager updated and review your account settings once a year.",
        links: [{ text: "Learn more", href: "https://tech-notes.example.org/about" }],
        hasPasswordField: false
      },
      blocklist
    );
    assertValidResultShape(res);
    assert.strictEqual(res.level, "safe");
  });

  await check("Gmail redirect wrapper unwrapping catches hidden destination", () => {
    const unwrapped = detector.unwrapRedirectUrl(
      "https://www.google.com/url?q=https%3A%2F%2Fpaypal-login-alert.xyz%2Fverify&sa=D"
    );
    assert.strictEqual(unwrapped, "https://paypal-login-alert.xyz/verify");
    const res = detector.analyzeLinks(
      [{ text: "paypal.com", href: "https://www.google.com/url?q=https%3A%2F%2Fpaypal-login-alert.xyz%2Fverify&sa=D" }],
      blocklist,
      ""
    );
    assert.ok(res.flaggedLinks.length > 0, "Expected wrapped phishing link to be flagged");
  });

  console.log("\n5. Enhanced Levenshtein Domain Lookalike Analysis");
  await check("1-char typosquat (amazn.com) returns brand, distance=1, similarity", () => {
    const res = detector.analyzeUrl("https://www.amazn.com./login", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "high");
    assert.ok(res.details.lookalikeMatch, "Expected lookalikeMatch metadata");
    assert.strictEqual(res.details.lookalikeMatch.brand, "Amazon");
    assert.strictEqual(res.details.lookalikeMatch.editDistance, 1);
    assert.ok(res.details.lookalikeMatch.similarity >= 0.8);
  });

  await check("2-char typosquat (micorsoft.com) returns brand, distance=2, similarity", () => {
    const res = detector.analyzeUrl("https://micorsoft.com/signin", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "suspicious");
    assert.ok(res.details.lookalikeMatch);
    assert.strictEqual(res.details.lookalikeMatch.brand, "Microsoft");
    assert.strictEqual(res.details.lookalikeMatch.editDistance, 2);
    assert.ok(res.details.lookalikeMatch.similarity >= 0.72);
  });

  await check("Hyphenated spoof (pay-pal.com) is flagged with brand details", () => {
    const res = detector.analyzeUrl("https://pay-pal.com/account", blocklist);
    assertValidResultShape(res);
    assert.ok(LEVEL_RANK[res.level] >= LEVEL_RANK.suspicious);
    assert.strictEqual(res.details.lookalikeMatch.brand, "PayPal");
    assert.strictEqual(res.details.lookalikeMatch.matchType, "hyphenated-spoof");
  });

  await check("Exact official domains & subdomains skip lookalike warnings", () => {
    for (const url of ["https://www.paypal.com/signin", "https://retail.onlinesbi.sbi/retail", "https://mail.google.com/"]) {
      const res = detector.analyzeUrl(url, blocklist);
      assert.strictEqual(res.level, "safe");
      assert.strictEqual(res.details.isOfficialBrand, true);
      assert.strictEqual(res.details.lookalikeMatch, null);
    }
  });

  await check("Short unrelated domains do not false-positive against 3-letter brands", () => {
    for (const url of ["https://sun.example.org", "https://art.example.org", "https://use.org", "https://app.io"]) {
      const res = detector.analyzeUrl(url, blocklist);
      assert.strictEqual(res.level, "safe", `Unexpected warning on short domain ${url}: ${JSON.stringify(res.reasons)}`);
    }
  });

  await check("Levenshtein & normalizeDomain helpers", () => {
    assert.strictEqual(detector.levenshtein("paypal", "paypal"), 0);
    assert.strictEqual(detector.levenshtein("paypal", "payapl"), 2);
    assert.strictEqual(detector.levenshtein("microsoft", "micorsoft"), 2);
    assert.strictEqual(detector.levenshtein("amazon", "amazn"), 1);
    const norm = detector.normalizeDomain("WWW.Login.PayPal.CO.UK.");
    assert.strictEqual(norm.registrableDomain, "paypal.co.uk");
    assert.strictEqual(norm.label, "paypal");
  });

  console.log("\n6. Sensitivity Modes (Low, Balanced, Strict, Custom)");
  const mildScamEmail = {
    mode: "email",
    title: "Account update reminder",
    sender: { name: "Billing Team", email: "billing@notice-portal.net" },
    text: "Your account will be locked unless you act within 24 hours. Please confirm your account details.",
    links: [{ text: "Open portal", href: "https://notice-portal.net/update" }]
  };

  await check("Urgency score scales up from Low -> Balanced -> Strict", () => {
    const low = detector.analyze(mildScamEmail, blocklist, { sensitivity: "low" });
    const balanced = detector.analyze(mildScamEmail, blocklist, { sensitivity: "balanced" });
    const strict = detector.analyze(mildScamEmail, blocklist, { sensitivity: "strict" });
    assert.ok(low.score < balanced.score, `Expected low (${low.score}) < balanced (${balanced.score})`);
    assert.ok(balanced.score < strict.score, `Expected balanced (${balanced.score}) < strict (${strict.score})`);
    assert.strictEqual(low.details.sensitivityMode, "low");
    assert.strictEqual(balanced.details.sensitivityMode, "balanced");
    assert.strictEqual(strict.details.sensitivityMode, "strict");
  });

  await check("Custom maxEditDistance=1 skips 2-char typosquat while maxEditDistance=2 catches it", () => {
    const strictDist = detector.analyzeUrl("https://micorsoft.com/login", blocklist, {
      sensitivity: "custom",
      customSensitivity: { maxEditDistance: 1, urgencyThreshold: "medium", bannerTrigger: "suspicious" }
    });
    const stdDist = detector.analyzeUrl("https://micorsoft.com/login", blocklist, {
      sensitivity: "custom",
      customSensitivity: { maxEditDistance: 2, urgencyThreshold: "medium", bannerTrigger: "suspicious" }
    });
    assert.strictEqual(strictDist.level, "safe");
    assert.strictEqual(stdDist.level, "suspicious");
  });

  await check("Custom bannerTrigger='high' hides banner on suspicious but shows on high", () => {
    const susp = detector.analyzeUrl("https://micorsoft.com/login", blocklist, {
      sensitivity: "custom",
      customSensitivity: { maxEditDistance: 2, urgencyThreshold: "medium", bannerTrigger: "high" }
    });
    assert.strictEqual(susp.level, "suspicious");
    assert.strictEqual(susp.details.shouldShowBanner, false);

    const high = detector.analyzeUrl("https://paypa1.com/account", blocklist, {
      sensitivity: "custom",
      customSensitivity: { maxEditDistance: 2, urgencyThreshold: "medium", bannerTrigger: "high" }
    });
    assert.strictEqual(high.level, "high");
    assert.strictEqual(high.details.shouldShowBanner, true);
  });

  await check("Custom urgencyThreshold='low' scores higher than 'high'", () => {
    const lowThresh = detector.analyze(mildScamEmail, blocklist, {
      sensitivity: "custom",
      customSensitivity: { maxEditDistance: 2, urgencyThreshold: "low", bannerTrigger: "suspicious" }
    });
    const highThresh = detector.analyze(mildScamEmail, blocklist, {
      sensitivity: "custom",
      customSensitivity: { maxEditDistance: 2, urgencyThreshold: "high", bannerTrigger: "suspicious" }
    });
    assert.ok(lowThresh.score > highThresh.score);
  });

  console.log("\n7. Remote Blocklist Fetch, Validation & Offline Fallback");
  await check("Valid remote JSON merges cleanly and uses anonymous GET options", async () => {
    let capturedOptions = null;
    const mockFetch = async (_url, opts) => {
      capturedOptions = opts;
      return {
        ok: true,
        json: async () => ({
          version: "2.0.0",
          updatedAt: "2026-12-25T12:00:00Z",
          domains: ["newly-spotted-scam.example", "paypal-login-alert.xyz"],
          keywords: ["double your crypto today"]
        })
      };
    };

    const res = await blocklistSync.fetchAndMergeRemoteBlocklist({
      remoteUrl: "https://example.org/public-blocklist.json",
      bundledList: blocklist,
      fetchImpl: mockFetch,
      nowIso: "2026-12-25T12:05:00Z"
    });

    assert.strictEqual(res.ok, true);
    assert.strictEqual(res.status, "up-to-date");
    assert.strictEqual(res.source, "remote");
    assert.strictEqual(res.lastFetchedAt, "2026-12-25T12:05:00Z");
    assert.ok(res.blocklist.knownPhishingDomains.includes("newly-spotted-scam.example"));
    assert.strictEqual(capturedOptions.method, "GET");
    assert.strictEqual(capturedOptions.credentials, "omit");
    assert.strictEqual(capturedOptions.referrerPolicy, "no-referrer");
    assert.strictEqual(capturedOptions.cache, "no-store");

    // Verify detector flags the newly merged domain
    const checkUrl = detector.analyzeUrl("https://newly-spotted-scam.example/login", res.blocklist);
    assert.strictEqual(checkUrl.level, "high");
  });

  await check("Invalid JSON payload is rejected and falls back to bundled list", async () => {
    const mockFetch = async () => ({
      ok: true,
      json: async () => { throw new SyntaxError("Unexpected token"); }
    });

    const res = await blocklistSync.fetchAndMergeRemoteBlocklist({
      remoteUrl: "https://example.org/broken.json",
      bundledList: blocklist,
      fetchImpl: mockFetch
    });

    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.status, "error");
    assert.strictEqual(res.source, "bundled");
    assert.strictEqual(res.blocklist.version, blocklist.version);
  });

  await check("Schema-invalid JSON (missing version/arrays or bad types) is rejected", async () => {
    const bad1 = blocklistSync.validateRemoteBlocklistSchema({ domains: [123, 456], version: "2.0" });
    assert.strictEqual(bad1.valid, false);
    const bad2 = blocklistSync.validateRemoteBlocklistSchema({ domains: ["evil.example"] }); // missing version/updatedAt
    assert.strictEqual(bad2.valid, false);
    const bad3 = blocklistSync.validateRemoteBlocklistSchema({ version: "2.0", scamPatterns: [{ pattern: "[unclosed" }] });
    assert.strictEqual(bad3.valid, false);
  });

  await check("Offline network failure falls back gracefully without throwing", async () => {
    const mockFetch = async () => {
      throw new Error("Network unreachable");
    };
    const res = await blocklistSync.fetchAndMergeRemoteBlocklist({
      remoteUrl: "https://example.org/feed.json",
      bundledList: blocklist,
      fetchImpl: mockFetch
    });

    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.status, "fallback");
    assert.strictEqual(res.source, "bundled");
    assert.strictEqual(res.blocklist.version, blocklist.version);
  });

  await check("Empty remote URL stays cleanly on bundled local fallback", async () => {
    const res = await blocklistSync.fetchAndMergeRemoteBlocklist({
      remoteUrl: "",
      bundledList: blocklist
    });
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.status, "fallback");
    assert.strictEqual(res.source, "bundled");
  });

  await check("Non-HTTPS remote URLs are rejected (except localhost)", () => {
    assert.strictEqual(blocklistSync.isAllowedFeedUrl("https://example.org/list.json"), true);
    assert.strictEqual(blocklistSync.isAllowedFeedUrl("http://localhost:8080/list.json"), true);
    assert.strictEqual(blocklistSync.isAllowedFeedUrl("http://example.org/list.json"), false);
    assert.strictEqual(blocklistSync.isAllowedFeedUrl("https://user:pass@example.org/list.json"), false);
  });

  console.log("\n8. Unicode Homoglyph & Punycode Spoof Detection");
  await check("Cyrillic 'а' in pаypal.com sets matchType='homoglyph' and identifies PayPal", () => {
    const res = detector.analyzeUrl("https://p\u0430ypal.com/signin", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "high");
    assert.ok(res.details.lookalikeMatch);
    assert.strictEqual(res.details.lookalikeMatch.brand, "PayPal");
    assert.strictEqual(res.details.lookalikeMatch.officialDomain, "paypal.com");
    assert.strictEqual(res.details.lookalikeMatch.matchType, "homoglyph");
  });

  await check("Greek 'ο' in gοοgle.com sets matchType='homoglyph' and identifies Google", () => {
    const res = detector.analyzeUrl("https://g\u03bf\u03bfgle.com/login", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "high");
    assert.ok(res.details.lookalikeMatch);
    assert.strictEqual(res.details.lookalikeMatch.brand, "Google");
    assert.strictEqual(res.details.lookalikeMatch.matchType, "homoglyph");
  });

  await check("Multi-char Cyrillic homoglyph (аррӏе.com) identifies Apple", () => {
    const res = detector.analyzeUrl("https://\u0430\u0440\u0440\u04cf\u0435.com/account", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "high");
    assert.ok(res.details.lookalikeMatch);
    assert.strictEqual(res.details.lookalikeMatch.brand, "Apple");
    assert.strictEqual(res.details.lookalikeMatch.matchType, "homoglyph");
  });

  await check("Punycode xn--pple-43d.com decodes and sets matchType='punycode' for Apple", () => {
    assert.strictEqual(detector.decodePunycodeDomain("xn--pple-43d.com"), "\u0430pple.com");
    const res = detector.analyzeUrl("https://xn--pple-43d.com/login", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "high");
    assert.ok(res.details.lookalikeMatch);
    assert.strictEqual(res.details.lookalikeMatch.brand, "Apple");
    assert.strictEqual(res.details.lookalikeMatch.matchType, "punycode");
  });

  await check("Punycode xn--pypal-4ve.com decodes and sets matchType='punycode' for PayPal", () => {
    const res = detector.analyzeUrl("https://xn--pypal-4ve.com/signin", blocklist);
    assertValidResultShape(res);
    assert.strictEqual(res.level, "high");
    assert.ok(res.details.lookalikeMatch);
    assert.strictEqual(res.details.lookalikeMatch.brand, "PayPal");
    assert.strictEqual(res.details.lookalikeMatch.matchType, "punycode");
  });

  await check("Non-brand Punycode domain is still flagged without inventing a brand", () => {
    const res = detector.analyzeUrl("https://xn--bcher-kva.example/info", blocklist);
    assertValidResultShape(res);
    assert.ok(LEVEL_RANK[res.level] >= LEVEL_RANK.suspicious);
    assert.strictEqual(res.details.lookalikeMatch, null);
  });

  console.log("\n9. URL Mismatch, Redirect Unwrapping & Shortener + Urgency");
  await check("Embedded domain inside anchor text ('Visit paypal.com now') catches mismatch", () => {
    const res = detector.analyzeLinks(
      [{ text: "Visit paypal.com now", href: "https://totally-different-site.net/login" }],
      blocklist,
      ""
    );
    assert.ok(res.findings.some((f) => f.code === "link-text-mismatch"));
    assert.strictEqual(res.flaggedLinks[0].displayedDomain, "paypal.com");
    assert.strictEqual(res.flaggedLinks[0].actualDomain, "totally-different-site.net");
  });

  await check("Document filenames like invoice.pdf are not misread as domains", () => {
    assert.strictEqual(detector.extractDomainFromText("Download invoice.pdf"), null);
    assert.strictEqual(detector.extractDomainFromText("report-2026.xlsx"), null);
  });

  await check("Outlook SafeLinks and Facebook redirect wrappers unwrap cleanly", () => {
    const outlook = detector.unwrapRedirectUrl(
      "https://nam10.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypal-login-alert.xyz%2Fverify&data=05"
    );
    assert.strictEqual(outlook, "https://paypal-login-alert.xyz/verify");
    const fb = detector.unwrapRedirectUrl(
      "https://l.facebook.com/l.php?u=https%3A%2F%2Fpaypa1.com%2Freset&h=AT0"
    );
    assert.strictEqual(fb, "https://paypa1.com/reset");
  });

  await check("Shortener alone in benign email stays safe, but shortener + urgency warns and advises direct visit", () => {
    const benign = detector.analyze(
      {
        mode: "email",
        title: "Weekly meetup notes",
        sender: { name: "Community Club", email: "notes@community-club.org" },
        text: "Thanks for joining Saturday! Here are the slides from the talk.",
        links: [{ text: "View slides", href: "https://bit.ly/meetup-slides" }]
      },
      blocklist
    );
    assert.strictEqual(benign.level, "safe");

    const urgent = detector.analyze(
      {
        mode: "email",
        title: "Urgent action required",
        sender: { name: "Account Team", email: "alerts@generic-mail.net" },
        text: "Act immediately within 24 hours or your account will be suspended.",
        links: [{ text: "Review now", href: "https://bit.ly/urgent-check" }]
      },
      blocklist
    );
    assertValidResultShape(urgent);
    assert.ok(LEVEL_RANK[urgent.level] >= LEVEL_RANK.suspicious);
    assert.ok(urgent.details.signalCodes.includes("shortener-with-urgency"));
    assert.ok(
      urgent.reasons.some((r) => r.toLowerCase().includes("official site directly")),
      `Expected advice to visit official site directly, got: ${JSON.stringify(urgent.reasons)}`
    );
  });

  console.log("\n10. Gmail Display-Name Spoofing");
  await check("Display name embedding official email/domain from mismatched sender is flagged", () => {
    const res = detector.analyze(
      {
        mode: "email",
        title: "Receipt attached",
        sender: { name: "security@paypal.com", email: "mailer@untrusted-host.net" },
        text: "Please check your latest receipt.",
        links: []
      },
      blocklist
    );
    assertValidResultShape(res);
    assert.ok(LEVEL_RANK[res.level] >= LEVEL_RANK.suspicious);
    assert.ok(res.details.signalCodes.includes("sender-display-name-domain-spoof"));
    assert.ok(res.suggestedOfficialSite && res.suggestedOfficialSite.name === "PayPal");
  });

  await check("Display name using homoglyph brand name ('Pаypal Support') is caught", () => {
    const res = detector.analyzeSender(
      { name: "P\u0430ypal Support", email: "help@other-domain.net" },
      blocklist
    );
    assert.ok(res.findings.some((f) => f.code === "sender-display-name-mismatch"));
    assert.ok(res.suggestedOfficialSite && res.suggestedOfficialSite.name === "PayPal");
  });

  await check("Genuine official sender with matching display name stays safe", () => {
    const res = detector.analyze(
      {
        mode: "email",
        title: "Your PayPal receipt",
        sender: { name: "PayPal (service@paypal.com)", email: "service@paypal.com" },
        text: "Thank you for your recent purchase.",
        links: [{ text: "paypal.com", href: "https://www.paypal.com/activity" }]
      },
      blocklist
    );
    assert.strictEqual(res.level, "safe");
  });

  console.log("\n11. Local Allowlist & Exportable Report Queue (engine/storage.js)");
  await check("Allowlist normalization, add/remove, and subdomain matching work cleanly", () => {
    assert.strictEqual(storage.normalizeAllowlistDomain("https://WWW.Example.COM/path?q=1"), "example.com");
    assert.strictEqual(storage.normalizeAllowlistDomain("user@mail.example.org"), "mail.example.org");
    assert.strictEqual(storage.normalizeAllowlistDomain("javascript:alert(1)"), "");
    assert.strictEqual(storage.normalizeAllowlistDomain("*"), "");

    let list = [];
    list = storage.addToAllowlist(list, "https://www.my-bank.example/");
    list = storage.addToAllowlist(list, "my-bank.example");
    assert.deepStrictEqual(list, ["my-bank.example"]);
    assert.strictEqual(storage.isDomainAllowlisted("portal.my-bank.example", list), true);
    assert.strictEqual(storage.isDomainAllowlisted("other-bank.example", list), false);

    list = storage.removeFromAllowlist(list, "my-bank.example");
    assert.deepStrictEqual(list, []);
  });

  await check("Allowlisted domain suppresses warnings in analyzeUrl() and analyze()", () => {
    const flaggedUrl = detector.analyzeUrl("https://paypal-login-alert.xyz/verify", blocklist);
    assert.strictEqual(flaggedUrl.level, "high");

    const suppressedUrl = detector.analyzeUrl("https://paypal-login-alert.xyz/verify", blocklist, {
      allowlist: ["paypal-login-alert.xyz"]
    });
    assert.strictEqual(suppressedUrl.level, "safe");
    assert.strictEqual(suppressedUrl.details.allowlisted, true);
    assert.strictEqual(suppressedUrl.details.shouldShowBanner, false);

    const suppressedEmail = detector.analyze(
      {
        mode: "email",
        title: "Urgent update",
        sender: { name: "PayPal Desk", email: "team@trusted-partner.example" },
        text: "Act within 24 hours to verify your account.",
        links: []
      },
      blocklist,
      { allowlist: ["trusted-partner.example"] }
    );
    assert.strictEqual(suppressedEmail.level, "safe");
    assert.strictEqual(suppressedEmail.details.allowlisted, true);
  });

  await check("Exported report payload strips query strings, fragments, and credentials", () => {
    const entries = [
      storage.buildReportEntry(
        {
          type: "scam",
          url: "https://user:secret@evil.example/login?token=PRIVATE123#hash",
          domain: "evil.example",
          riskLevel: "high",
          note: "Suspicious login form"
        },
        "2026-12-26T06:00:00Z"
      ),
      storage.buildReportEntry(
        { type: "false_positive", domain: "shop.example", riskLevel: "suspicious" },
        "2026-12-26T06:01:00Z"
      ),
      storage.buildReportEntry(
        { type: "dismissed", domain: "promo.example", riskLevel: "suspicious" },
        "2026-12-26T06:02:00Z"
      )
    ];

    const exported = storage.buildExportableReportsPayload(entries, ["shop.example"], "2026-12-26T06:05:00Z");
    assert.deepStrictEqual(exported.counts, { total: 3, scam: 1, falsePositive: 1, dismissed: 1 });
    assert.strictEqual(exported.trustedDomainsCount, 1);
    assert.strictEqual(exported.reports[0].sanitizedPath, "https://evil.example/login");
    assert.ok(!JSON.stringify(exported).includes("PRIVATE123"));
    assert.ok(!JSON.stringify(exported).includes("secret"));
    assert.strictEqual(exported.reports[2].sanitizedPath, "");
  });

  console.log("\n12. Strict HTTPS-Only Blocklist Feed URL Validation");
  await check("validateFeedUrlConfig allows https:// and empty string, rejects http:// and credentials", () => {
    assert.deepStrictEqual(blocklistSync.validateFeedUrlConfig(""), { valid: true, url: "" });
    assert.deepStrictEqual(blocklistSync.validateFeedUrlConfig("   "), { valid: true, url: "" });
    const good = blocklistSync.validateFeedUrlConfig("https://example.org/blocklist.json");
    assert.strictEqual(good.valid, true);
    assert.strictEqual(good.url, "https://example.org/blocklist.json");

    assert.strictEqual(blocklistSync.validateFeedUrlConfig("http://example.org/list.json").valid, false);
    assert.strictEqual(blocklistSync.validateFeedUrlConfig("http://localhost:8080/list.json").valid, false);
    assert.strictEqual(blocklistSync.validateFeedUrlConfig("ftp://example.org/list.json").valid, false);
    assert.strictEqual(blocklistSync.validateFeedUrlConfig("javascript:alert(1)").valid, false);
    assert.strictEqual(blocklistSync.validateFeedUrlConfig("https://user:pass@example.org/list.json").valid, false);
    assert.strictEqual(blocklistSync.validateFeedUrlConfig("not a url").valid, false);
  });

  console.log(`\nResults: ${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    process.exit(1);
  }
})();
