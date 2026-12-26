/**
 * Local Shield — Remote Blocklist Schema Validator & Sync Helper
 * ----------------------------------------------------------------
 * Pure, dependency-free helper shared by the MV3 service worker and Node.js tests.
 *
 * Privacy contract:
 * - Performs ONLY anonymous HTTP GET requests for a public static JSON blocklist.
 * - Sends NO cookies, NO credentials, NO referrer, NO user IDs, NO browsing data.
 * - Falls back gracefully to the bundled data/blocklist.json whenever offline,
 *   unconfigured, timed out, or if schema validation fails.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.PhishGuardBlocklistSync = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  // Safe placeholder constant — empty by default so fresh installs stay 100% offline
  // until pointed at a trusted public static JSON feed (e.g. a GitHub Pages / CDN file).
  const DEFAULT_REMOTE_BLOCKLIST_URL = "";
  const SYNC_INTERVAL_MINUTES = 12 * 60; // 12 hours
  const STALE_AFTER_MS = SYNC_INTERVAL_MINUTES * 60 * 1000;
  const DEFAULT_TIMEOUT_MS = 8000;
  const MAX_DOMAINS = 25000;
  const MAX_LIST_ITEMS = 1000;

  function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
  }

  /**
   * Check that a configured remote feed URL uses HTTPS (or localhost HTTP for testing).
   */
  function isAllowedFeedUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    const trimmed = rawUrl.trim();
    if (!trimmed) return false;
    try {
      const parsed = new URL(trimmed);
      if (parsed.username || parsed.password) return false;
      if (parsed.protocol === "https:") return true;
      if (
        parsed.protocol === "http:" &&
        (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
      ) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  /**
   * Strictly validate a user-entered blocklist feed URL from popup settings.
   * Empty string is allowed (resets to bundled local blocklist).
   * Non-empty URLs MUST use https:// without embedded credentials.
   *
   * @returns {{ valid: boolean, url: string, error?: string }}
   */
  function validateFeedUrlConfig(rawUrl) {
    if (typeof rawUrl !== "string") {
      return { valid: false, url: "", error: "Feed URL must be text." };
    }
    const trimmed = rawUrl.trim();
    if (!trimmed) {
      return { valid: true, url: "" };
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { valid: false, url: "", error: "Enter a valid https:// URL (or leave blank for local list)." };
    }
    if (parsed.protocol !== "https:") {
      return { valid: false, url: "", error: "Only https:// blocklist feed URLs are allowed for privacy and security." };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, url: "", error: "Feed URL must not contain embedded usernames or passwords." };
    }
    return { valid: true, url: parsed.href };
  }

  function sanitizeStringArray(arr, maxLen) {
    if (!Array.isArray(arr)) return null;
    const out = [];
    for (const item of arr) {
      if (typeof item !== "string") return null;
      const clean = item.trim().toLowerCase();
      if (!clean || clean.length > 253) continue;
      out.push(clean);
      if (out.length >= maxLen) break;
    }
    return out;
  }

  function validateRuleArray(arr) {
    if (!Array.isArray(arr)) return null;
    const out = [];
    for (const rule of arr) {
      if (!isPlainObject(rule) || typeof rule.pattern !== "string" || !rule.pattern.trim()) {
        return null;
      }
      // Reject uncompilable regular expressions early
      try {
        new RegExp(rule.pattern, "i");
      } catch {
        return null;
      }
      out.push({
        id: typeof rule.id === "string" ? rule.id.slice(0, 80) : `remote-rule-${out.length}`,
        region: typeof rule.region === "string" ? rule.region.slice(0, 40) : "Global",
        pattern: rule.pattern.slice(0, 400),
        weight: Number.isFinite(Number(rule.weight))
          ? Math.min(50, Math.max(5, Number(rule.weight)))
          : 18,
        reason: typeof rule.reason === "string" && rule.reason.trim()
          ? rule.reason.trim().slice(0, 240)
          : "This text matches a pattern commonly used in phishing scams."
      });
      if (out.length >= MAX_LIST_ITEMS) break;
    }
    return out;
  }

  function validateBrandsArray(arr) {
    if (!Array.isArray(arr)) return null;
    const out = [];
    for (const brand of arr) {
      if (!isPlainObject(brand) || typeof brand.name !== "string" || !brand.name.trim()) {
        return null;
      }
      const domains = sanitizeStringArray(brand.domains, 30);
      if (!domains || domains.length === 0) return null;
      const keywords = Array.isArray(brand.keywords)
        ? sanitizeStringArray(brand.keywords, 20) || [brand.name.trim().toLowerCase()]
        : [brand.name.trim().toLowerCase()];
      const officialUrl = typeof brand.officialUrl === "string" && /^https:\/\//i.test(brand.officialUrl.trim())
        ? brand.officialUrl.trim()
        : `https://${domains[0]}`;
      out.push({
        name: brand.name.trim().slice(0, 80),
        category: typeof brand.category === "string" ? brand.category.slice(0, 40) : "general",
        domains,
        officialUrl,
        keywords
      });
      if (out.length >= MAX_LIST_ITEMS) break;
    }
    return out;
  }

  /**
   * Validate a fetched remote blocklist JSON payload before accepting it.
   * Accepts both the extension's native field names (`knownPhishingDomains`,
   * `scamPatterns`, etc.) and common aliases (`domains`, `keywords`).
   *
   * @returns {{ valid: boolean, normalized?: object, error?: string }}
   */
  function validateRemoteBlocklistSchema(data) {
    if (!isPlainObject(data)) {
      return { valid: false, error: "Blocklist JSON must be an object." };
    }

    const version = typeof data.version === "string" && data.version.trim()
      ? data.version.trim().slice(0, 40)
      : null;
    const updatedAt = typeof data.updatedAt === "string" && data.updatedAt.trim()
      ? data.updatedAt.trim().slice(0, 60)
      : null;

    if (!version && !updatedAt) {
      return { valid: false, error: "Missing required version or updatedAt field." };
    }

    const normalized = {
      version: version || "remote",
      updatedAt: updatedAt || new Date().toISOString()
    };

    let hasRecognizedCollection = false;

    // Domains (native `knownPhishingDomains` or alias `domains`)
    const rawDomains = data.knownPhishingDomains !== undefined
      ? data.knownPhishingDomains
      : data.domains;
    if (rawDomains !== undefined) {
      const domains = sanitizeStringArray(rawDomains, MAX_DOMAINS);
      if (domains === null) {
        return { valid: false, error: "Domains field must be an array of strings." };
      }
      normalized.knownPhishingDomains = domains;
      hasRecognizedCollection = true;
    }

    // Suspicious TLDs
    if (data.suspiciousTlds !== undefined) {
      const tlds = sanitizeStringArray(data.suspiciousTlds, MAX_LIST_ITEMS);
      if (tlds === null) {
        return { valid: false, error: "suspiciousTlds must be an array of strings." };
      }
      normalized.suspiciousTlds = tlds.map((t) => (t.startsWith(".") ? t : "." + t));
      hasRecognizedCollection = true;
    }

    // URL shorteners
    if (data.urlShorteners !== undefined) {
      const shorteners = sanitizeStringArray(data.urlShorteners, MAX_LIST_ITEMS);
      if (shorteners === null) {
        return { valid: false, error: "urlShorteners must be an array of strings." };
      }
      normalized.urlShorteners = shorteners;
      hasRecognizedCollection = true;
    }

    // Free email domains
    if (data.freeEmailDomains !== undefined) {
      const freeDomains = sanitizeStringArray(data.freeEmailDomains, MAX_LIST_ITEMS);
      if (freeDomains === null) {
        return { valid: false, error: "freeEmailDomains must be an array of strings." };
      }
      normalized.freeEmailDomains = freeDomains;
      hasRecognizedCollection = true;
    }

    // Protected brands
    if (data.protectedBrands !== undefined) {
      const brands = validateBrandsArray(data.protectedBrands);
      if (brands === null) {
        return { valid: false, error: "protectedBrands entries must include valid name and domains array." };
      }
      normalized.protectedBrands = brands;
      hasRecognizedCollection = true;
    }

    // Scam rule arrays
    if (data.regionalScamIndicators !== undefined) {
      const indicators = validateRuleArray(data.regionalScamIndicators);
      if (indicators === null) {
        return { valid: false, error: "regionalScamIndicators contains an invalid rule." };
      }
      normalized.regionalScamIndicators = indicators;
      hasRecognizedCollection = true;
    }

    if (data.scamPatterns !== undefined) {
      const patterns = validateRuleArray(data.scamPatterns);
      if (patterns === null) {
        return { valid: false, error: "scamPatterns contains an invalid rule." };
      }
      normalized.scamPatterns = patterns;
      hasRecognizedCollection = true;
    }

    // Optional plain keyword array alias (`keywords`)
    if (data.keywords !== undefined) {
      const keywords = sanitizeStringArray(data.keywords, MAX_LIST_ITEMS);
      if (keywords === null) {
        return { valid: false, error: "keywords must be an array of strings." };
      }
      normalized.keywords = keywords;
      hasRecognizedCollection = true;
    }

    if (!hasRecognizedCollection) {
      return {
        valid: false,
        error: "Remote blocklist contained no recognized arrays (domains, keywords, suspiciousTlds, protectedBrands, or scamPatterns)."
      };
    }

    return { valid: true, normalized };
  }

  /**
   * Deduplicate and merge a validated remote blocklist into the bundled base list,
   * so offline/base protections are never lost.
   */
  function mergeBlocklists(baseList, remoteList) {
    const base = isPlainObject(baseList) ? baseList : {};
    const remote = isPlainObject(remoteList) ? remoteList : {};

    function mergeStrings(a, b) {
      const set = new Set();
      if (Array.isArray(a)) a.forEach((s) => set.add(String(s).trim().toLowerCase()));
      if (Array.isArray(b)) b.forEach((s) => set.add(String(s).trim().toLowerCase()));
      return Array.from(set).filter(Boolean);
    }

    function mergeById(a, b) {
      const map = new Map();
      (Array.isArray(a) ? a : []).forEach((item) => {
        if (item && item.id) map.set(item.id, item);
      });
      (Array.isArray(b) ? b : []).forEach((item) => {
        if (item && item.id) map.set(item.id, item);
      });
      return Array.from(map.values());
    }

    function mergeBrands(a, b) {
      const map = new Map();
      (Array.isArray(a) ? a : []).forEach((item) => {
        if (item && item.name) map.set(item.name.toLowerCase(), item);
      });
      (Array.isArray(b) ? b : []).forEach((item) => {
        if (item && item.name) map.set(item.name.toLowerCase(), item);
      });
      return Array.from(map.values());
    }

    // Convert optional simple `keywords` list into safe literal-escaped heuristic rules
    const keywordRules = Array.isArray(remote.keywords)
      ? remote.keywords.map((kw, idx) => ({
          id: `remote-kw-${idx}`,
          region: "Remote",
          pattern: kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
          weight: 16,
          reason: "This text contains a phrase flagged by your updated scam blocklist."
        }))
      : [];

    const mergedScamPatterns = mergeById(
      base.scamPatterns,
      [].concat(Array.isArray(remote.scamPatterns) ? remote.scamPatterns : [], keywordRules)
    );

    return {
      version: remote.version || base.version || "1.0.0",
      updatedAt: remote.updatedAt || base.updatedAt || new Date().toISOString(),
      description: base.description || "Local Shield merged blocklist",
      knownPhishingDomains: mergeStrings(base.knownPhishingDomains, remote.knownPhishingDomains),
      suspiciousTlds: mergeStrings(base.suspiciousTlds, remote.suspiciousTlds),
      urlShorteners: mergeStrings(base.urlShorteners, remote.urlShorteners),
      freeEmailDomains: mergeStrings(base.freeEmailDomains, remote.freeEmailDomains),
      protectedBrands: mergeBrands(base.protectedBrands, remote.protectedBrands),
      regionalScamIndicators: mergeById(base.regionalScamIndicators, remote.regionalScamIndicators),
      scamPatterns: mergedScamPatterns
    };
  }

  /**
   * Perform an anonymous GET fetch for a public remote blocklist, validate its
   * schema, and merge with bundledList. Never throws — returns a structured outcome.
   *
   * @param {object} params
   * @param {string} params.remoteUrl
   * @param {object} params.bundledList
   * @param {Function} [params.fetchImpl]  Injectable for tests
   * @param {number} [params.timeoutMs]
   * @param {string} [params.nowIso]
   */
  async function fetchAndMergeRemoteBlocklist(params) {
    const opts = params || {};
    const remoteUrl = typeof opts.remoteUrl === "string" ? opts.remoteUrl.trim() : "";
    const bundledList = isPlainObject(opts.bundledList) ? opts.bundledList : {};
    const fetchFn = typeof opts.fetchImpl === "function" ? opts.fetchImpl : (typeof fetch === "function" ? fetch : null);
    const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : DEFAULT_TIMEOUT_MS;
    const attemptIso = opts.nowIso || new Date().toISOString();

    if (!remoteUrl) {
      return {
        ok: false,
        status: "fallback",
        source: "bundled",
        blocklist: bundledList,
        lastFetchedAt: null,
        lastAttemptAt: attemptIso,
        error: "No remote blocklist URL configured. Using bundled local list."
      };
    }

    if (!isAllowedFeedUrl(remoteUrl)) {
      return {
        ok: false,
        status: "error",
        source: "bundled",
        blocklist: bundledList,
        lastFetchedAt: null,
        lastAttemptAt: attemptIso,
        error: "Remote blocklist URL must use https:// without embedded credentials."
      };
    }

    if (!fetchFn) {
      return {
        ok: false,
        status: "fallback",
        source: "bundled",
        blocklist: bundledList,
        lastFetchedAt: null,
        lastAttemptAt: attemptIso,
        error: "Fetch API unavailable. Using bundled local list."
      };
    }

    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

    try {
      const response = await fetchFn(remoteUrl, {
        method: "GET",
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: { Accept: "application/json" },
        signal: controller ? controller.signal : undefined
      });

      if (!response || !response.ok) {
        return {
          ok: false,
          status: "error",
          source: "bundled",
          blocklist: bundledList,
          lastFetchedAt: null,
          lastAttemptAt: attemptIso,
          error: `Remote server returned HTTP ${response ? response.status : "error"}.`
        };
      }

      let json;
      try {
        json = await response.json();
      } catch {
        return {
          ok: false,
          status: "error",
          source: "bundled",
          blocklist: bundledList,
          lastFetchedAt: null,
          lastAttemptAt: attemptIso,
          error: "Remote blocklist response was not valid JSON."
        };
      }

      const validation = validateRemoteBlocklistSchema(json);
      if (!validation.valid) {
        return {
          ok: false,
          status: "error",
          source: "bundled",
          blocklist: bundledList,
          lastFetchedAt: null,
          lastAttemptAt: attemptIso,
          error: validation.error || "Remote blocklist failed validation."
        };
      }

      const merged = mergeBlocklists(bundledList, validation.normalized);
      return {
        ok: true,
        status: "up-to-date",
        source: "remote",
        blocklist: merged,
        lastFetchedAt: attemptIso,
        lastAttemptAt: attemptIso,
        error: null
      };
    } catch (err) {
      const isAbort = err && err.name === "AbortError";
      return {
        ok: false,
        status: "fallback",
        source: "bundled",
        blocklist: bundledList,
        lastFetchedAt: null,
        lastAttemptAt: attemptIso,
        error: isAbort
          ? "Remote blocklist request timed out. Using bundled local list."
          : "Offline or unreachable feed. Using bundled local list."
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * Determine if the cached blocklist metadata is stale and should sync again.
   */
  function isSyncStale(meta, maxAgeMs, nowMs) {
    if (!meta || !meta.lastFetchedAt) return true;
    const fetchedMs = Date.parse(meta.lastFetchedAt);
    if (!Number.isFinite(fetchedMs)) return true;
    const ageLimit = Number.isFinite(maxAgeMs) ? maxAgeMs : STALE_AFTER_MS;
    const current = Number.isFinite(nowMs) ? nowMs : Date.now();
    return current - fetchedMs >= ageLimit;
  }

  return {
    DEFAULT_REMOTE_BLOCKLIST_URL,
    SYNC_INTERVAL_MINUTES,
    STALE_AFTER_MS,
    DEFAULT_TIMEOUT_MS,
    isAllowedFeedUrl,
    validateFeedUrlConfig,
    validateRemoteBlocklistSchema,
    mergeBlocklists,
    fetchAndMergeRemoteBlocklist,
    isSyncStale
  };
});
