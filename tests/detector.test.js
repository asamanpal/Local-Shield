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

  console.log(`\nResults: ${passed} passed, ${failed} failed\n`);
  if (failed > 0) {
    process.exit(1);
  }
})();
