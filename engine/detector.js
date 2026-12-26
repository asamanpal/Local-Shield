/**
 * Local Shield — Client-Side Phishing & Scam Detection Engine
 * -----------------------------------------------------------
 * Runs 100% locally in the browser (MV3 service worker & content script)
 * and in Node.js for automated testing. Zero network calls, zero telemetry.
 *
 * Returns structured results:
 *   {
 *     level: "safe" | "suspicious" | "high",
 *     score: number,
 *     reasons: string[],            // Plain-language explanations for users
 *     details: object,              // Structured diagnostic info (local only)
 *     suggestedOfficialSite: { name: string, url: string } | null
 *   }
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.PhishGuardDetector = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  // Common multi-part public suffixes so we extract registrable domains properly
  const MULTI_PART_TLDS = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in", "firm.in", "ind.in",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "com.mx", "com.sg", "com.hk", "com.tw",
    "co.za", "co.kr", "com.tr", "com.cn", "org.cn"
  ]);

  // Unicode homoglyph mapping (Cyrillic, Greek, Latin-extended lookalikes)
  const UNICODE_CONFUSABLES = {
    "\u0430": "a", "\u0410": "a", // Cyrillic а, А
    "\u0435": "e", "\u0415": "e", // Cyrillic е, Е
    "\u043e": "o", "\u041e": "o", // Cyrillic о, О
    "\u0440": "p", "\u0420": "p", // Cyrillic р, Р
    "\u0441": "c", "\u0421": "c", // Cyrillic с, С
    "\u0443": "y", "\u0423": "y", // Cyrillic у, У
    "\u0445": "x", "\u0425": "x", // Cyrillic х, Х
    "\u0456": "i", "\u0406": "i", // Cyrillic і, І
    "\u0455": "s", "\u0405": "s", // Cyrillic ѕ, Ѕ
    "\u043a": "k", "\u041a": "k", // Cyrillic к, К
    "\u043c": "m", "\u041c": "m", // Cyrillic м, М
    "\u0442": "t", "\u0422": "t", // Cyrillic т, Т
    "\u04bb": "h", "\u041d": "h", // Cyrillic һ, Н
    "\u0432": "b", "\u0412": "b", // Cyrillic в, В
    "\u04cf": "l", "\u04c0": "l", // Cyrillic palochka ӏ, Ӏ
    "\u0433": "r", "\u043f": "n", "\u0448": "w", "\u0458": "j", // Cyrillic г, п, ш, ј
    "\u03b1": "a", "\u0391": "a", // Greek α, Α
    "\u03b5": "e", "\u0395": "e", // Greek ε, Ε
    "\u03bf": "o", "\u039f": "o", // Greek ο, Ο
    "\u03c1": "p", "\u03a1": "p", // Greek ρ, Ρ
    "\u03b9": "i", "\u0399": "i", // Greek ι, Ι
    "\u03ba": "k", "\u039a": "k", // Greek κ, Κ
    "\u03bd": "v", "\u039d": "n", // Greek ν, Ν
    "\u03c5": "u", "\u03c4": "t", "\u03bc": "m", "\u03c7": "x", "\u03b7": "n", "\u03c2": "c",
    "\u00e0": "a", "\u00e1": "a", "\u00e2": "a", "\u00e3": "a", "\u00e4": "a", "\u00e5": "a",
    "\u00e8": "e", "\u00e9": "e", "\u00ea": "e", "\u00eb": "e",
    "\u00ec": "i", "\u00ed": "i", "\u00ee": "i", "\u00ef": "i",
    "\u00f2": "o", "\u00f3": "o", "\u00f4": "o", "\u00f5": "o", "\u00f6": "o",
    "\u00f9": "u", "\u00fa": "u", "\u00fb": "u", "\u00fc": "u",
    "\u00f1": "n", "\u00e7": "c", "\u0131": "i", "\u0142": "l", "\u0261": "g", "\u0251": "a", "\u0180": "b"
  };

  // Urgency/pressure rule IDs that amplify risk when paired with URL shorteners
  const URGENCY_RULE_IDS = new Set([
    "urgent-time-pressure",
    "account-suspension",
    "credential-request",
    "india-kyc-expire",
    "india-upi-pin",
    "india-utility-cutoff",
    "india-aadhaar-sim",
    "courier-fee",
    "tax-refund-threat",
    "secrecy-coercion"
  ]);

  // Words commonly paired with brand names on phishing domains
  const PHISHING_DOMAIN_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "update", "account", "alert", "auth", "unlock", "recover", "recovery",
    "reset", "kyc", "pan", "billing", "invoice", "refund", "reward", "prize",
    "claim", "cashback", "parcel", "delivery", "redelivery", "customs", "track",
    "tracking", "support", "helpdesk", "netbanking", "yono", "wallet", "confirm",
    "suspended", "locked", "otp", "pay", "fee", "portal", "check"
  ];

  // Safe local/internal protocols we never treat as phishing
  const IGNORED_PROTOCOLS = new Set([
    "chrome:", "chrome-extension:", "edge:", "about:", "moz-extension:",
    "data:", "blob:", "file:", "mailto:", "tel:", "javascript:"
  ]);

  const DEFAULT_CUSTOM_SENSITIVITY = {
    maxEditDistance: 2,          // 1 | 2 | 3
    urgencyThreshold: "medium",  // "low" | "medium" | "high"
    bannerTrigger: "suspicious"  // "suspicious" (suspicious + high) | "high" (high only)
  };

  const URGENCY_MULTIPLIERS = {
    low: 1.35,    // Lower cue threshold -> alerts sooner on mild urgency wording
    medium: 1.0,  // Balanced default
    high: 0.65    // Higher cue threshold -> requires stronger urgency cues
  };

  const SENSITIVITY_PRESETS = {
    low: {
      suspicious: 35,
      high: 65,
      maxEditDistance: 1,
      urgencyMultiplier: 0.65,
      bannerTrigger: "suspicious"
    },
    balanced: {
      suspicious: 25,
      high: 55,
      maxEditDistance: 2,
      urgencyMultiplier: 1.0,
      bannerTrigger: "suspicious"
    },
    strict: {
      suspicious: 18,
      high: 42,
      maxEditDistance: 2,
      urgencyMultiplier: 1.35,
      bannerTrigger: "suspicious"
    }
  };

  /**
   * Minimal fallback config used if blocklist.json hasn't loaded yet.
   */
  const DEFAULT_BLOCKLIST = {
    version: "0.0.0-fallback",
    knownPhishingDomains: [],
    suspiciousTlds: [".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click", ".buzz", ".pw"],
    urlShorteners: ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "shorturl.at"],
    freeEmailDomains: ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "icloud.com"],
    protectedBrands: [],
    regionalScamIndicators: [],
    scamPatterns: []
  };

  function safeLower(str) {
    return typeof str === "string" ? str.trim().toLowerCase() : "";
  }

  /**
   * Resolve active sensitivity configuration across Low, Balanced, Strict, and Custom.
   * Accepts backward-compatible alias "relaxed" -> "low".
   */
  function resolveSensitivityConfig(options) {
    const opts = options || {};
    let mode = safeLower(opts.sensitivity || "balanced");
    if (mode === "relaxed") mode = "low";

    if (mode === "custom") {
      const rawCustom = opts.customSensitivity && typeof opts.customSensitivity === "object"
        ? opts.customSensitivity
        : DEFAULT_CUSTOM_SENSITIVITY;

      const parsedDist = Number(rawCustom.maxEditDistance);
      const maxEditDistance = Number.isFinite(parsedDist)
        ? Math.min(3, Math.max(1, Math.round(parsedDist)))
        : DEFAULT_CUSTOM_SENSITIVITY.maxEditDistance;

      const rawUrgency = safeLower(rawCustom.urgencyThreshold || DEFAULT_CUSTOM_SENSITIVITY.urgencyThreshold);
      const urgencyThreshold = URGENCY_MULTIPLIERS[rawUrgency] ? rawUrgency : "medium";
      const urgencyMultiplier = URGENCY_MULTIPLIERS[urgencyThreshold];

      const bannerTrigger = rawCustom.bannerTrigger === "high" ? "high" : "suspicious";

      // Slightly tighten/relax overall score thresholds in line with chosen urgency sensitivity
      const suspicious = urgencyThreshold === "low" ? 20 : urgencyThreshold === "high" ? 32 : 25;
      const high = urgencyThreshold === "low" ? 48 : urgencyThreshold === "high" ? 62 : 55;

      return {
        mode: "custom",
        suspicious,
        high,
        maxEditDistance,
        urgencyThreshold,
        urgencyMultiplier,
        bannerTrigger
      };
    }

    const preset = SENSITIVITY_PRESETS[mode] || SENSITIVITY_PRESETS.balanced;
    return Object.assign(
      {
        mode: SENSITIVITY_PRESETS[mode] ? mode : "balanced",
        urgencyThreshold: mode === "strict" ? "low" : mode === "low" ? "high" : "medium"
      },
      preset
    );
  }

  /**
   * Determine whether a warning banner should be displayed under the active trigger rule.
   */
  function shouldShowBanner(level, bannerTrigger) {
    if (level === "high") return true;
    if (level === "suspicious") return bannerTrigger !== "high";
    return false;
  }

  /**
   * Parse a URL string safely. Adds https:// if a bare hostname is passed.
   */
  function parseUrl(input) {
    if (!input || typeof input !== "string") return null;
    const trimmed = input.trim();
    if (!trimmed || trimmed.startsWith("#")) return null;

    let candidate = trimmed;
    if (!/^[a-z][a-z0-9+.-]*:/i.test(candidate)) {
      if (/^[\w.\-]+\.[a-z]{2,}(\/|$|\?|#)/i.test(candidate)) {
        candidate = "https://" + candidate;
      } else {
        return null;
      }
    }

    try {
      const parsed = new URL(candidate);
      if (IGNORED_PROTOCOLS.has(parsed.protocol)) {
        return { ignored: true, url: parsed, protocol: parsed.protocol };
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { ignored: true, url: parsed, protocol: parsed.protocol };
      }
      return { ignored: false, url: parsed, protocol: parsed.protocol };
    } catch {
      return null;
    }
  }

  /**
   * Normalize a hostname or domain string:
   * lowercases, strips trailing dots, strips leading "www.", and extracts
   * the registrable domain and second-level label.
   */
  function normalizeDomain(input) {
    const raw = safeLower(input).replace(/\.+$/, "").replace(/^www\./, "");
    if (!raw) return { hostname: "", registrableDomain: "", label: "" };
    const registrableDomain = getRegistrableDomain(raw);
    const label = getMainLabel(registrableDomain);
    return { hostname: raw, registrableDomain, label };
  }

  /**
   * Extract the registrable domain (eTLD+1 approximation) from a hostname.
   * Example: "login.mail.paypal.co.uk" -> "paypal.co.uk"
   */
  function getRegistrableDomain(hostname) {
    if (!hostname) return "";
    const clean = safeLower(hostname).replace(/\.+$/, "").replace(/^www\./, "");
    if (!clean || isIpAddress(clean)) return clean;

    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");

    const lastTwo = parts.slice(-2).join(".");
    if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  /**
   * Get the main brand label from a registrable domain.
   * Example: "paypal.co.uk" -> "paypal", "secure-bank.xyz" -> "secure-bank"
   */
  function getMainLabel(domain) {
    if (!domain) return "";
    const reg = getRegistrableDomain(domain);
    const parts = reg.split(".");
    return parts[0] || "";
  }

  /**
   * Return the top-level domain including leading dot, e.g. ".xyz" or ".co.uk".
   */
  function getTld(hostname) {
    const clean = safeLower(hostname).replace(/\.+$/, "");
    if (!clean || isIpAddress(clean)) return "";
    const parts = clean.split(".").filter(Boolean);
    if (parts.length < 2) return "";
    return "." + parts[parts.length - 1];
  }

  /**
   * Check whether a hostname is an IPv4 or IPv6 literal.
   */
  function isIpAddress(hostname) {
    const clean = safeLower(hostname).replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
    if (clean.includes(":") && /^[0-9a-f:]+$/i.test(clean)) return true;
    return false;
  }

  /**
   * Check if a hostname matches a domain or is a subdomain of it.
   */
  function matchesDomain(hostname, targetDomain) {
    const h = safeLower(hostname).replace(/\.+$/, "");
    const t = safeLower(targetDomain).replace(/\.+$/, "").replace(/^www\./, "");
    if (!h || !t) return false;
    return h === t || h.endsWith("." + t);
  }

  /**
   * Check whether a hostname/domain is present in a user-managed local allowlist.
   */
  function isHostAllowlisted(hostnameOrDomain, allowlist) {
    if (!Array.isArray(allowlist) || allowlist.length === 0) return false;
    const clean = safeLower(hostnameOrDomain).replace(/\.+$/, "").replace(/^www\./, "");
    if (!clean) return false;
    for (const raw of allowlist) {
      const entry = safeLower(raw).replace(/\.+$/, "").replace(/^www\./, "");
      if (!entry || entry === "*") continue;
      if (clean === entry || clean.endsWith("." + entry)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Compact RFC 3492 Punycode decoder for a single DNS label (without "xn--" prefix).
   * Returns null if malformed.
   */
  function decodePunycodeLabel(label) {
    const clean = safeLower(label);
    if (!clean.startsWith("xn--")) return clean;
    const input = clean.slice(4);
    if (!input) return null;

    const base = 36;
    const tMin = 1;
    const tMax = 26;
    const skew = 38;
    const damp = 700;
    const initialBias = 72;
    const initialN = 0x80;
    const maxInt = 0x7fffffff;

    function adapt(delta, numPoints, firstTime) {
      let d = firstTime ? Math.floor(delta / damp) : (delta >> 1);
      d += Math.floor(d / numPoints);
      let k = 0;
      while (d > (((base - tMin) * tMax) >> 1)) {
        d = Math.floor(d / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
    }

    function basicToDigit(code) {
      if (code >= 0x30 && code <= 0x39) return 26 + (code - 0x30); // 0-9
      if (code >= 0x61 && code <= 0x7a) return code - 0x61;        // a-z
      return base;
    }

    const output = [];
    const basicEnd = input.lastIndexOf("-");
    if (basicEnd > 0) {
      for (let j = 0; j < basicEnd; j++) {
        const code = input.charCodeAt(j);
        if (code >= 0x80) return null;
        output.push(code);
      }
    }

    let n = initialN;
    let i = 0;
    let bias = initialBias;
    let idx = basicEnd > 0 ? basicEnd + 1 : 0;

    while (idx < input.length) {
      const oldI = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) return null;
        const digit = basicToDigit(input.charCodeAt(idx++));
        if (digit >= base) return null;
        if (digit > Math.floor((maxInt - i) / w)) return null;
        i += digit * w;
        const t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias);
        if (digit < t) break;
        const maxW = base - t;
        if (w > Math.floor(maxInt / maxW)) return null;
        w *= maxW;
      }

      const outLen = output.length + 1;
      bias = adapt(i - oldI, outLen, oldI === 0);
      if (Math.floor(i / outLen) > maxInt - n) return null;
      n += Math.floor(i / outLen);
      i %= outLen;

      if (n > 0x10ffff) return null;
      output.splice(i++, 0, n);
    }

    try {
      return String.fromCodePoint.apply(null, output);
    } catch {
      return null;
    }
  }

  /**
   * Decode any Punycode ("xn--") labels inside a hostname into Unicode.
   */
  function decodePunycodeDomain(hostname) {
    const clean = safeLower(hostname);
    if (!clean || !clean.includes("xn--")) return clean;
    return clean
      .split(".")
      .map((label) => (label.startsWith("xn--") ? (decodePunycodeLabel(label) || label) : label))
      .join(".");
  }

  /**
   * Detect mixed Unicode scripts or Punycode (IDN) labels in a hostname.
   */
  function inspectUnicodeAndPunycode(hostname) {
    const raw = safeLower(hostname);
    const hasPunycode = raw.split(".").some((label) => label.startsWith("xn--"));
    const decoded = hasPunycode ? decodePunycodeDomain(raw) : raw;
    let hasNonAscii = false;
    let hasLatin = false;
    let hasCyrillic = false;
    let hasGreek = false;

    for (const ch of decoded) {
      const code = ch.codePointAt(0);
      if (code > 127) hasNonAscii = true;
      if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a)) {
        hasLatin = true;
      } else if (code >= 0x0400 && code <= 0x04ff) {
        hasCyrillic = true;
      } else if (code >= 0x0370 && code <= 0x03ff) {
        hasGreek = true;
      }
    }

    const mixedScript = hasLatin && (hasCyrillic || hasGreek);
    return { hasPunycode, hasNonAscii, mixedScript, hasCyrillic, hasGreek, decoded };
  }

  /**
   * Normalize homoglyph characters into plain ASCII variants to catch lookalikes
   * such as "pаypal" (Cyrillic а), "paypa1", "g00gle", "arnazon", "vvhatsapp".
   */
  function normalizeHomoglyphs(text, digitAsLetter) {
    if (!text) return "";
    let out = "";
    for (const ch of safeLower(text)) {
      const code = ch.codePointAt(0);
      if (UNICODE_CONFUSABLES[ch]) {
        out += UNICODE_CONFUSABLES[ch];
      } else if (code >= 0xff01 && code <= 0xff5e) {
        // Full-width ASCII variants
        out += String.fromCharCode(code - 0xfee0).toLowerCase();
      } else if (digitAsLetter === "l" && ch === "1") {
        out += "l";
      } else if (digitAsLetter === "i" && ch === "1") {
        out += "i";
      } else if (ch === "0") {
        out += "o";
      } else if (ch === "3") {
        out += "e";
      } else if (ch === "4") {
        out += "a";
      } else if (ch === "5") {
        out += "s";
      } else if (ch === "6") {
        out += "g";
      } else if (ch === "8") {
        out += "b";
      } else {
        out += ch;
      }
    }
    return out
      .replace(/rn/g, "m")
      .replace(/vv/g, "w")
      .replace(/cl/g, "d");
  }

  /**
   * Iterative Levenshtein edit distance between two strings.
   */
  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    let prev = new Array(b.length + 1);
    let curr = new Array(b.length + 1);

    for (let j = 0; j <= b.length; j++) prev[j] = j;

    for (let i = 1; i <= a.length; i++) {
      curr[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        curr[j] = Math.min(
          prev[j] + 1,       // deletion
          curr[j - 1] + 1,   // insertion
          prev[j - 1] + cost // substitution
        );
      }
      const tmp = prev;
      prev = curr;
      curr = tmp;
    }
    return prev[b.length];
  }

  /**
   * Normalized similarity score between two strings in [0, 1].
   */
  function computeSimilarity(a, b) {
    const s1 = safeLower(a);
    const s2 = safeLower(b);
    const maxLen = Math.max(s1.length, s2.length);
    if (maxLen === 0) return 1;
    const dist = levenshtein(s1, s2);
    return Number((1 - dist / maxLen).toFixed(2));
  }

  /**
   * Check whether a hostname belongs to any official domain of a brand.
   */
  function findOfficialBrandForHost(hostname, brands) {
    const normalized = normalizeDomain(hostname).hostname;
    for (const brand of brands) {
      if (brand.domains && brand.domains.some((d) => matchesDomain(normalized, d))) {
        return brand;
      }
    }
    return null;
  }

  /**
   * Find the closest impersonated protected brand using normalized Levenshtein distance
   * combined with homoglyph/digit-swap and hyphenated spoof checks.
   */
  function findBestBrandLookalike(hostname, brands, maxEditDistance, metaOpts) {
    const rawNorm = normalizeDomain(hostname);
    const decodedHost = decodePunycodeDomain(rawNorm.hostname);
    const { hostname: cleanHost, registrableDomain: regDomain, label: mainLabel } = normalizeDomain(decodedHost);
    if (!regDomain || !mainLabel) return null;

    const officialMatch = findOfficialBrandForHost(rawNorm.hostname, brands);
    if (officialMatch) return null;

    const inputHadPunycode = rawNorm.hostname.split(".").some((lbl) => lbl.startsWith("xn--"));
    const originalHadNonAscii = metaOpts && typeof metaOpts.originalInput === "string"
      ? /[^\x00-\x7f]/.test(metaOpts.originalInput)
      : /[^\x00-\x7f]/.test(rawNorm.hostname);
    const punycodeMatchType = (inputHadPunycode && !originalHadNonAscii) ? "punycode" : "homoglyph";

    const allowedMaxDist = Number.isFinite(maxEditDistance)
      ? Math.min(3, Math.max(1, Math.round(maxEditDistance)))
      : 2;

    const compactLabel = mainLabel.replace(/-/g, "");
    const normL = normalizeHomoglyphs(mainLabel, "l");
    const normI = normalizeHomoglyphs(mainLabel, "i");
    const normCompactL = normalizeHomoglyphs(compactLabel, "l");
    const normCompactI = normalizeHomoglyphs(compactLabel, "i");

    let best = null;

    for (const brand of brands) {
      const brandDomains = Array.isArray(brand.domains) ? brand.domains : [];
      for (const officialDomainRaw of brandDomains) {
        const officialNorm = normalizeDomain(officialDomainRaw);
        const bLabel = officialNorm.label;
        if (!bLabel || bLabel.length < 3) continue;

        // 1. Exact same label on an unofficial TLD (e.g. paypal.xyz vs paypal.com)
        if (mainLabel === bLabel) {
          if (bLabel.length >= 4) {
            return {
              brand,
              officialDomain: officialNorm.registrableDomain,
              candidateDomain: rawNorm.registrableDomain,
              decodedDomain: regDomain,
              editDistance: 0,
              similarity: 1,
              matchType: inputHadPunycode ? punycodeMatchType : "wrong-tld"
            };
          }
          continue;
        }

        // 2. Hyphenated spoof (e.g. pay-pal.com, micro-soft.net)
        if (mainLabel.includes("-") && compactLabel === bLabel && bLabel.length >= 4) {
          return {
            brand,
            officialDomain: officialNorm.registrableDomain,
            candidateDomain: rawNorm.registrableDomain,
            decodedDomain: regDomain,
            editDistance: levenshtein(mainLabel, bLabel),
            similarity: computeSimilarity(mainLabel, bLabel),
            matchType: "hyphenated-spoof"
          };
        }

        // 3. Homoglyph / digit-substitution / punycode-decoded exact match
        // (e.g. paypa1.com, pаypal.com, xn--pple-43d.com, arnazon.com)
        if (
          normL === bLabel ||
          normI === bLabel ||
          (bLabel.length >= 4 && (normCompactL === bLabel || normCompactI === bLabel))
        ) {
          const rawDist = levenshtein(mainLabel, bLabel);
          return {
            brand,
            officialDomain: officialNorm.registrableDomain,
            candidateDomain: rawNorm.registrableDomain,
            decodedDomain: regDomain,
            editDistance: rawDist,
            similarity: computeSimilarity(mainLabel, bLabel),
            matchType: inputHadPunycode ? punycodeMatchType : "homoglyph"
          };
        }

        // 4. General Levenshtein edit distance check (guard short domains against false positives)
        if (bLabel.length < 5) continue;

        const effectiveMaxDist = bLabel.length >= 9
          ? allowedMaxDist
          : Math.min(allowedMaxDist, 2);

        const distCandidates = [
          levenshtein(mainLabel, bLabel),
          levenshtein(normL, bLabel),
          levenshtein(normI, bLabel)
        ];
        const minDist = Math.min.apply(null, distCandidates);

        if (minDist > 0 && minDist <= effectiveMaxDist) {
          const maxLen = Math.max(mainLabel.length, bLabel.length);
          const normSimilarity = Number((1 - minDist / maxLen).toFixed(2));
          const minSimilarity = allowedMaxDist >= 3 ? 0.65 : 0.72;

          if (normSimilarity >= minSimilarity && Math.abs(mainLabel.length - bLabel.length) <= effectiveMaxDist) {
            if (!best || minDist < best.editDistance || (minDist === best.editDistance && normSimilarity > best.similarity)) {
              best = {
                brand,
                officialDomain: officialNorm.registrableDomain,
                candidateDomain: rawNorm.registrableDomain,
                decodedDomain: regDomain,
                editDistance: minDist,
                similarity: normSimilarity,
                matchType: inputHadPunycode ? punycodeMatchType : "typosquat"
              };
            }
          }
        }
      }
    }

    return best;
  }

  /**
   * Check if a domain label contains a brand impersonation pattern, homoglyph,
   * Punycode/mixed script, lookalike typo, or misleading subdomain.
   */
  function checkBrandImpersonation(hostname, brands, originalInput, maxEditDistance) {
    const findings = [];
    const { hostname: cleanHost, registrableDomain: regDomain, label: mainLabel } = normalizeDomain(hostname);
    const officialMatch = findOfficialBrandForHost(cleanHost, brands);
    if (officialMatch) {
      return { findings, officialMatch, impersonatedBrand: null, lookalikeMatch: null };
    }

    const subdomainPart = regDomain && cleanHost.length > regDomain.length
      ? cleanHost.slice(0, cleanHost.length - regDomain.length - 1)
      : "";

    const normL = normalizeHomoglyphs(mainLabel, "l");
    const normI = normalizeHomoglyphs(mainLabel, "i");
    const unicodeInfo = inspectUnicodeAndPunycode(originalInput || cleanHost);
    const rawUnicodeCheck = inspectUnicodeAndPunycode(cleanHost);
    const decodedNorm = normalizeDomain(rawUnicodeCheck.decoded || cleanHost);

    let impersonatedBrand = null;
    let lookalikeMatch = null;

    // 1. Misleading subdomain containing the full official domain (e.g. paypal.com.evil.xyz)
    if (subdomainPart) {
      for (const brand of brands) {
        const fullOfficialDomains = (brand.domains || []).map((d) => normalizeDomain(d).registrableDomain);
        const matchedOfficial = fullOfficialDomains.find(
          (d) => d && (subdomainPart === d || subdomainPart.endsWith("." + d) || subdomainPart.includes(d + "."))
        );
        if (matchedOfficial) {
          impersonatedBrand = brand;
          lookalikeMatch = {
            brand: brand.name,
            officialDomain: matchedOfficial,
            candidateDomain: regDomain,
            editDistance: 0,
            similarity: 1,
            matchType: "misleading-subdomain"
          };
          findings.push({
            weight: 60,
            code: "misleading-subdomain",
            brand: brand.name,
            reason: `This address puts "${brand.name}" near the front to look official, but it actually belongs to "${regDomain}".`
          });
          return { findings, officialMatch: null, impersonatedBrand, lookalikeMatch };
        }
      }
    }

    // 2. Normalized Levenshtein, homoglyph, Punycode, hyphenated spoof & wrong-TLD analysis
    const match = findBestBrandLookalike(cleanHost, brands, maxEditDistance, { originalInput });
    if (match) {
      impersonatedBrand = match.brand;
      lookalikeMatch = {
        brand: match.brand.name,
        officialDomain: match.officialDomain,
        candidateDomain: match.candidateDomain,
        editDistance: match.editDistance,
        similarity: match.similarity,
        matchType: match.matchType
      };

      if (match.matchType === "punycode") {
        findings.push({
          weight: 58,
          code: "punycode-lookalike",
          brand: match.brand.name,
          reason: `This website address uses encoded Punycode characters (${regDomain}) to imitate the official ${match.brand.name} site (${match.officialDomain}).`
        });
      } else if (match.matchType === "homoglyph") {
        const isUnicodeConfusable = unicodeInfo.mixedScript || unicodeInfo.hasNonAscii || rawUnicodeCheck.mixedScript;
        findings.push({
          weight: 62,
          code: isUnicodeConfusable ? "mixed-script-homoglyph" : "homoglyph-lookalike",
          brand: match.brand.name,
          reason: isUnicodeConfusable
            ? `This website address (${decodedNorm.registrableDomain}) uses lookalike letters from another alphabet to imitate ${match.brand.name} (${match.officialDomain}).`
            : `This website address (${regDomain}) uses lookalike letters or numbers to imitate the official ${match.brand.name} site (${match.officialDomain}).`
        });
      } else if (match.matchType === "hyphenated-spoof") {
        findings.push({
          weight: 50,
          code: "hyphenated-brand-spoof",
          brand: match.brand.name,
          reason: `This website address (${regDomain}) adds extra dashes to imitate the official ${match.brand.name} site (${match.officialDomain}).`
        });
      } else if (match.matchType === "wrong-tld") {
        findings.push({
          weight: 36,
          code: "brand-wrong-tld",
          brand: match.brand.name,
          reason: `This site uses the name "${match.brand.name}" on an unofficial website ending (${regDomain}) instead of ${match.officialDomain}.`
        });
      } else {
        const charWord = match.editDistance === 1 ? "1 character" : `${match.editDistance} characters`;
        findings.push({
          weight: match.editDistance === 1 ? 56 : 42,
          code: "typosquat-lookalike",
          brand: match.brand.name,
          reason: `This website address (${regDomain}) looks nearly identical to ${match.brand.name} (${match.officialDomain}) — only ${charWord} different.`
        });
      }
      return { findings, officialMatch: null, impersonatedBrand, lookalikeMatch };
    }

    // 3. Mixed-script or Punycode IDN check when no specific protected brand matched
    if (unicodeInfo.mixedScript || rawUnicodeCheck.mixedScript) {
      findings.push({
        weight: 60,
        code: "mixed-script-homoglyph",
        reason: "This website address mixes letters from different alphabets to disguise itself as another site."
      });
    } else if (unicodeInfo.hasPunycode || rawUnicodeCheck.hasPunycode) {
      findings.push({
        weight: 30,
        code: "punycode-domain",
        reason: "This website address uses encoded special characters (Punycode), which scammers sometimes use to mimic trusted names."
      });
    }

    // 4. Brand name (including homoglyph-normalized) combined with phishing words in domain/subdomain
    const tokens = cleanHost.split(/[^a-z0-9]+/).filter(Boolean);
    const normTokensL = tokens.map((t) => normalizeHomoglyphs(t, "l"));
    const normTokensI = tokens.map((t) => normalizeHomoglyphs(t, "i"));
    const compactLabel = mainLabel.replace(/-/g, "");
    const normCompactL = normL.replace(/-/g, "");
    const normCompactI = normI.replace(/-/g, "");

    for (const brand of brands) {
      const uniqueBrandLabels = Array.from(
        new Set((brand.domains || []).map((d) => getMainLabel(d)).filter(Boolean))
      );
      const hasBrandInDomain = uniqueBrandLabels.some((bLabel) => {
        if (bLabel.length >= 4) {
          return (
            mainLabel.includes(bLabel) ||
            compactLabel.includes(bLabel) ||
            normCompactL.includes(bLabel) ||
            normCompactI.includes(bLabel) ||
            tokens.includes(bLabel) ||
            normTokensL.includes(bLabel) ||
            normTokensI.includes(bLabel)
          );
        }
        return tokens.includes(bLabel) || normTokensL.includes(bLabel) || normTokensI.includes(bLabel);
      });

      if (hasBrandInDomain) {
        const hasPhishWord = PHISHING_DOMAIN_KEYWORDS.some(
          (kw) => mainLabel.includes(kw) || subdomainPart.includes(kw)
        );
        if (hasPhishWord) {
          impersonatedBrand = brand;
          const officialDomain = normalizeDomain(brand.domains[0] || "").registrableDomain;
          lookalikeMatch = {
            brand: brand.name,
            officialDomain,
            candidateDomain: regDomain,
            editDistance: levenshtein(mainLabel, getMainLabel(officialDomain)),
            similarity: computeSimilarity(mainLabel, getMainLabel(officialDomain)),
            matchType: "brand-keyword-combo"
          };
          findings.push({
            weight: 38,
            code: "brand-keyword-combo",
            brand: brand.name,
            reason: `This address pairs "${brand.name}" with words like login, verify, or update on an unofficial site (${regDomain}).`
          });
          break;
        }
      }
    }

    return { findings, officialMatch: null, impersonatedBrand, lookalikeMatch };
  }

  /**
   * Unwrap known safe redirect wrappers (such as Gmail's google.com/url?q=...).
   */
  function unwrapRedirectUrl(rawHref) {
    const parsedInfo = parseUrl(rawHref);
    if (!parsedInfo || parsedInfo.ignored) return rawHref;
    const u = parsedInfo.url;
    const host = safeLower(u.hostname);
    if ((host === "www.google.com" || host === "google.com") && u.pathname === "/url") {
      const target = u.searchParams.get("q") || u.searchParams.get("url");
      if (target && /^https?:\/\//i.test(target)) {
        return target;
      }
    }
    if (host.endsWith("safelinks.protection.outlook.com")) {
      const target = u.searchParams.get("url");
      if (target && /^https?:\/\//i.test(target)) {
        return target;
      }
    }
    if ((host === "l.facebook.com" || host === "lm.facebook.com") && u.pathname === "/l.php") {
      const target = u.searchParams.get("u");
      if (target && /^https?:\/\//i.test(target)) {
        return target;
      }
    }
    return rawHref;
  }

  /**
   * Try to extract a domain or URL explicitly written inside visible link or sender display text.
   * Handles both bare URLs ("paypal.com/login") and short phrases ("Visit paypal.com now").
   */
  function extractDomainFromText(text) {
    if (!text || typeof text !== "string") return null;
    const trimmed = text.trim();
    const urlMatch = trimmed.match(/^(?:https?:\/\/)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?:\/[^\s]*)?$/i);
    if (urlMatch && urlMatch[1]) {
      const candidate = urlMatch[1].toLowerCase();
      if (/\.(pdf|doc|docx|xls|xlsx|png|jpg|jpeg|gif|zip|txt|csv)$/i.test(candidate)) {
        return null;
      }
      return candidate;
    }

    // Check embedded URL or domain inside short anchor/display text
    if (trimmed.length <= 120) {
      const embeddedMatch = trimmed.match(/(?:https?:\/\/|www\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,})(?:[/?#][^\s]*)?/i);
      if (embeddedMatch && embeddedMatch[1]) {
        const candidate = embeddedMatch[1].toLowerCase();
        if (/\.(pdf|doc|docx|xls|xlsx|png|jpg|jpeg|gif|zip|txt|csv|html?|php|jsp|aspx?)$/i.test(candidate)) {
          return null;
        }
        return candidate;
      }
    }
    return null;
  }

  /**
   * Extract an email domain or standalone domain appearing inside a sender display name
   * (e.g. "security@paypal.com" or "PayPal (paypal.com)").
   */
  function extractDomainFromDisplayName(displayName) {
    if (!displayName || typeof displayName !== "string") return null;
    const clean = displayName.trim();
    const emailMatch = clean.match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i);
    if (emailMatch && emailMatch[1]) {
      return getRegistrableDomain(emailMatch[1]);
    }
    return extractDomainFromText(clean) ? getRegistrableDomain(extractDomainFromText(clean)) : null;
  }

  /**
   * Analyze a single URL string.
   */
  function analyzeUrl(rawUrl, blocklist, options) {
    const list = blocklist || DEFAULT_BLOCKLIST;
    const opts = options || {};
    const sensitivityCfg = resolveSensitivityConfig(opts);

    const reasons = [];
    const seenReasons = new Set();
    let score = 0;
    const signals = [];
    let suggestedOfficialSite = null;

    function addFinding(weight, reason, code, extra) {
      score += weight;
      signals.push(Object.assign({ code, weight }, extra || {}));
      if (reason && !seenReasons.has(reason)) {
        seenReasons.add(reason);
        reasons.push(reason);
      }
    }

    const parsedInfo = parseUrl(rawUrl);
    if (!parsedInfo || parsedInfo.ignored) {
      return {
        level: "safe",
        score: 0,
        reasons: [],
        details: {
          type: "url",
          url: rawUrl || "",
          ignored: true,
          signals: [],
          lookalikeMatch: null,
          sensitivityMode: sensitivityCfg.mode,
          bannerTrigger: sensitivityCfg.bannerTrigger,
          shouldShowBanner: false
        },
        suggestedOfficialSite: null
      };
    }

    const u = parsedInfo.url;
    const hostname = safeLower(u.hostname);
    const regDomain = getRegistrableDomain(hostname);
    const tld = getTld(hostname);
    const brands = Array.isArray(list.protectedBrands) ? list.protectedBrands : [];

    // 0. Local user allowlist suppression
    if (isHostAllowlisted(hostname, opts.allowlist) || isHostAllowlisted(regDomain, opts.allowlist)) {
      return {
        level: "safe",
        score: 0,
        reasons: [],
        details: {
          type: "url",
          url: rawUrl,
          hostname,
          registrableDomain: regDomain,
          tld,
          allowlisted: true,
          isOfficialBrand: false,
          officialBrand: null,
          impersonatedBrand: null,
          lookalikeMatch: null,
          isShortener: false,
          sensitivityMode: sensitivityCfg.mode,
          bannerTrigger: sensitivityCfg.bannerTrigger,
          shouldShowBanner: false,
          signals: []
        },
        suggestedOfficialSite: null
      };
    }

    // 1. Exact or subdomain match against local/remote known phishing blocklist
    const blockedDomains = Array.isArray(list.knownPhishingDomains) ? list.knownPhishingDomains : [];
    const blocklistHit = blockedDomains.find((d) => matchesDomain(hostname, d));
    if (blocklistHit) {
      addFinding(
        75,
        `This website (${regDomain}) is listed in your scam blocklist.`,
        "local-blocklist-match",
        { matchedDomain: blocklistHit }
      );
    }

    // 2. Credential "@" trick in URL (e.g. https://paypal.com@evil.xyz)
    if (u.username || u.password || /https?:\/\/[^/]*@/.test(rawUrl)) {
      addFinding(
        50,
        "This link contains an \"@\" symbol to hide the real website you are being sent to.",
        "at-symbol-trick"
      );
    }

    // 3. Raw IP address instead of a normal website name
    if (isIpAddress(hostname)) {
      addFinding(
        40,
        "This link goes to a raw number address instead of a real company name, which is unusual and risky.",
        "ip-address-url"
      );
    }

    // 4. Suspicious / heavily abused TLDs
    const suspiciousTlds = Array.isArray(list.suspiciousTlds) ? list.suspiciousTlds : [];
    const isShortener = Array.isArray(list.urlShorteners) && list.urlShorteners.some((d) => matchesDomain(hostname, d));
    if (tld && suspiciousTlds.includes(tld)) {
      addFinding(
        18,
        `This site ends in "${tld}", a web ending often used for throwaway scam websites.`,
        "suspicious-tld",
        { tld }
      );
    }

    // 5. URL shortener warning
    if (isShortener && opts.flagShorteners !== false) {
      addFinding(
        opts.inEmail ? 16 : 10,
        `This link uses a link shortener (${regDomain}), which hides where it really goes.`,
        "url-shortener",
        { shortener: regDomain }
      );
    }

    // 6. Unusual port
    if (u.port && u.port !== "80" && u.port !== "443") {
      addFinding(
        18,
        "This link uses an unusual web address port, which normal banks and shops rarely use.",
        "unusual-port",
        { port: u.port }
      );
    }

    // 7. Excessive subdomains or hyphens
    const subdomainDepth = hostname.split(".").length - regDomain.split(".").length;
    if (subdomainDepth >= 3) {
      addFinding(
        18,
        "This web address has an unusually long chain of prefixes, often used to confuse readers.",
        "deep-subdomain"
      );
    }
    const hyphenCount = (getMainLabel(regDomain).match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      addFinding(
        16,
        "This website name uses many hyphens, which is common on imitation sites.",
        "many-hyphens"
      );
    }

    // 8. Brand impersonation, homoglyphs, Punycode, normalized Levenshtein lookalike check
    const rawHostMatch = (rawUrl || "").match(/^[a-z]+:\/\/([^/?#@]+)/i);
    const rawHostString = rawHostMatch ? rawHostMatch[1] : hostname;
    const brandCheck = checkBrandImpersonation(
      hostname,
      brands,
      rawHostString,
      sensitivityCfg.maxEditDistance
    );

    for (const f of brandCheck.findings) {
      addFinding(f.weight, f.reason, f.code, f.brand ? { brand: f.brand } : undefined);
    }

    if (brandCheck.impersonatedBrand) {
      suggestedOfficialSite = {
        name: brandCheck.impersonatedBrand.name,
        url: brandCheck.impersonatedBrand.officialUrl
      };
    }

    // 9. Plain HTTP on login/payment-like paths
    const pathLower = safeLower(u.pathname + u.search);
    if (
      parsedInfo.protocol === "http:" &&
      !isIpAddress(hostname) &&
      /(login|signin|sign-in|password|verify|billing|payment|bank|kyc|account|checkout)/.test(pathLower)
    ) {
      addFinding(
        26,
        "This sign-in or payment page is not encrypted (it uses http instead of https).",
        "insecure-http-sensitive"
      );
    }

    // 10. Official site bonus — ensure genuine official domains remain calm
    if (brandCheck.officialMatch && !blocklistHit) {
      score = 0;
      reasons.length = 0;
      signals.length = 0;
      suggestedOfficialSite = {
        name: brandCheck.officialMatch.name,
        url: brandCheck.officialMatch.officialUrl
      };
    }

    const level = score >= sensitivityCfg.high
      ? "high"
      : score >= sensitivityCfg.suspicious
        ? "suspicious"
        : "safe";

    return {
      level,
      score: Math.min(100, score),
      reasons,
      details: {
        type: "url",
        url: rawUrl,
        hostname,
        registrableDomain: regDomain,
        tld,
        isOfficialBrand: Boolean(brandCheck.officialMatch),
        officialBrand: brandCheck.officialMatch ? brandCheck.officialMatch.name : null,
        impersonatedBrand: brandCheck.impersonatedBrand ? brandCheck.impersonatedBrand.name : null,
        lookalikeMatch: brandCheck.lookalikeMatch,
        isShortener,
        sensitivityMode: sensitivityCfg.mode,
        bannerTrigger: sensitivityCfg.bannerTrigger,
        shouldShowBanner: shouldShowBanner(level, sensitivityCfg.bannerTrigger),
        appliedThresholds: {
          suspicious: sensitivityCfg.suspicious,
          high: sensitivityCfg.high,
          maxEditDistance: sensitivityCfg.maxEditDistance,
          urgencyThreshold: sensitivityCfg.urgencyThreshold
        },
        signals
      },
      suggestedOfficialSite
    };
  }

  /**
   * Analyze visible link text vs actual href destination across a list of links.
   */
  function analyzeLinks(links, blocklist, pageHost, options) {
    const list = blocklist || DEFAULT_BLOCKLIST;
    const brands = Array.isArray(list.protectedBrands) ? list.protectedBrands : [];
    const findings = [];
    const flaggedLinks = [];
    let suggestedOfficialSite = null;
    let firstLookalike = null;

    if (!Array.isArray(links)) {
      return { findings, flaggedLinks, suggestedOfficialSite, lookalikeMatch: null };
    }

    const safeLimit = Math.min(links.length, 60);
    const seenCodes = new Set();

    for (let i = 0; i < safeLimit; i++) {
      const link = links[i];
      if (!link || !link.href) continue;

      const unwrappedHref = unwrapRedirectUrl(link.href);
      const hrefInfo = parseUrl(unwrappedHref);
      if (!hrefInfo || hrefInfo.ignored) continue;

      const hrefHost = safeLower(hrefInfo.url.hostname);
      const hrefReg = getRegistrableDomain(hrefHost);
      const text = typeof link.text === "string" ? link.text.trim() : "";

      const sameAsPage = pageHost && matchesDomain(hrefHost, getRegistrableDomain(pageHost));

      // A. Visible text looks like a domain/URL but href goes somewhere else
      const textDomain = extractDomainFromText(text);
      if (textDomain) {
        const textReg = getRegistrableDomain(textDomain);
        if (textReg && hrefReg && textReg !== hrefReg) {
          const textBrand = findOfficialBrandForHost(textDomain, brands);
          const hrefBrand = findOfficialBrandForHost(hrefHost, brands);
          if (!(textBrand && hrefBrand && textBrand.name === hrefBrand.name)) {
            if (!seenCodes.has(`mismatch:${textReg}->${hrefReg}`)) {
              seenCodes.add(`mismatch:${textReg}->${hrefReg}`);
              findings.push({
                weight: 42,
                code: "link-text-mismatch",
                reason: `A link displays "${textReg}", but clicking it actually takes you to "${hrefReg}".`
              });
            }
            flaggedLinks.push({ text, href: unwrappedHref, displayedDomain: textReg, actualDomain: hrefReg, issue: "mismatch" });
            if (textBrand && !suggestedOfficialSite) {
              suggestedOfficialSite = { name: textBrand.name, url: textBrand.officialUrl };
            }
          }
        }
      }

      // B. Run full URL inspection on external / non-same-page links
      if (!sameAsPage) {
        const urlResult = analyzeUrl(
          unwrappedHref,
          list,
          Object.assign({}, options, { inEmail: true, flagShorteners: true })
        );
        if (urlResult.details.lookalikeMatch && !firstLookalike) {
          firstLookalike = urlResult.details.lookalikeMatch;
        }
        if (urlResult.level === "high") {
          const key = `link-high:${hrefReg}`;
          if (!seenCodes.has(key)) {
            seenCodes.add(key);
            findings.push({
              weight: Math.min(58, Math.max(35, urlResult.score)),
              code: "suspicious-link-destination",
              reason: urlResult.reasons[0] || `A link inside points to a risky website (${hrefReg}).`
            });
          }
          flaggedLinks.push({ text, href: unwrappedHref, actualDomain: hrefReg, issue: "high-risk-url", reasons: urlResult.reasons });
          if (urlResult.suggestedOfficialSite && !suggestedOfficialSite) {
            suggestedOfficialSite = urlResult.suggestedOfficialSite;
          }
        } else if (urlResult.details.isShortener) {
          if (!seenCodes.has("shortener-present")) {
            seenCodes.add("shortener-present");
            findings.push({
              weight: 16,
              code: "email-url-shortener",
              reason: `A link uses a shortener (${hrefReg}) that hides the real destination.`
            });
          }
          flaggedLinks.push({ text, href: unwrappedHref, actualDomain: hrefReg, issue: "shortener" });
        } else if (urlResult.level === "suspicious") {
          const key = `link-susp:${hrefReg}`;
          if (!seenCodes.has(key)) {
            seenCodes.add(key);
            findings.push({
              weight: 22,
              code: "suspicious-link",
              reason: urlResult.reasons[0] || `A link points to an unfamiliar or unusual address (${hrefReg}).`
            });
          }
          flaggedLinks.push({ text, href: unwrappedHref, actualDomain: hrefReg, issue: "suspicious-url", reasons: urlResult.reasons });
          if (urlResult.suggestedOfficialSite && !suggestedOfficialSite) {
            suggestedOfficialSite = urlResult.suggestedOfficialSite;
          }
        }

        // C. Visible link text names a brand in an action context while href goes to a non-official domain
        if (text && text.length <= 80 && !findOfficialBrandForHost(hrefHost, brands)) {
          const lowerText = safeLower(text);
          const looksLikeAction = /(login|log in|sign in|verify|update|confirm|unlock|claim|track|pay|view bill|reset)/.test(lowerText);
          if (looksLikeAction) {
            for (const brand of brands) {
              const kwMatch = (brand.keywords || []).some((kw) => {
                const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                return new RegExp(`\\b${escaped}\\b`, "i").test(lowerText);
              });
              if (kwMatch) {
                const key = `brand-link:${brand.name}:${hrefReg}`;
                if (!seenCodes.has(key)) {
                  seenCodes.add(key);
                  findings.push({
                    weight: 28,
                    code: "brand-action-mismatch",
                    reason: `A button or link asks you to act on your ${brand.name} account, but goes to "${hrefReg}" instead.`
                  });
                }
                flaggedLinks.push({ text, href: unwrappedHref, actualDomain: hrefReg, issue: "brand-mismatch", brand: brand.name });
                if (!suggestedOfficialSite) {
                  suggestedOfficialSite = { name: brand.name, url: brand.officialUrl };
                }
                break;
              }
            }
          }
        }
      }
    }

    return { findings, flaggedLinks, suggestedOfficialSite, lookalikeMatch: firstLookalike };
  }

  /**
   * Inspect text (email body, subject, or page text) for social-engineering
   * urgency cues and regional scam indicators.
   */
  function analyzeText(text, blocklist) {
    const list = blocklist || DEFAULT_BLOCKLIST;
    const findings = [];
    const matchedRules = [];

    if (!text || typeof text !== "string") {
      return { findings, matchedRules };
    }

    const sample = text.slice(0, 12000).replace(/\s+/g, " ");

    const allRules = []
      .concat(Array.isArray(list.regionalScamIndicators) ? list.regionalScamIndicators : [])
      .concat(Array.isArray(list.scamPatterns) ? list.scamPatterns : []);

    for (const rule of allRules) {
      if (!rule || !rule.pattern) continue;
      try {
        const re = new RegExp(rule.pattern, "i");
        const match = sample.match(re);
        if (match) {
          findings.push({
            weight: Number(rule.weight) || 15,
            code: rule.id || "scam-pattern",
            reason: rule.reason || "This text uses language commonly seen in phishing scams."
          });
          matchedRules.push({
            id: rule.id,
            region: rule.region || "Global",
            snippet: match[0].slice(0, 80)
          });
        }
      } catch {
        // Ignore malformed custom regex rules safely
      }
    }

    return { findings, matchedRules };
  }

  /**
   * Inspect an email sender's display name and address for impersonation clues.
   */
  function analyzeSender(sender, blocklist, options) {
    const list = blocklist || DEFAULT_BLOCKLIST;
    const brands = Array.isArray(list.protectedBrands) ? list.protectedBrands : [];
    const freeDomains = new Set(Array.isArray(list.freeEmailDomains) ? list.freeEmailDomains.map(safeLower) : []);
    const findings = [];
    let suggestedOfficialSite = null;
    let lookalikeMatch = null;

    if (!sender || !sender.email) {
      return { findings, suggestedOfficialSite, senderDomain: "", lookalikeMatch: null };
    }

    const email = safeLower(sender.email);
    const displayName = typeof sender.name === "string" ? sender.name.trim() : "";
    const atIdx = email.lastIndexOf("@");
    const senderDomain = atIdx >= 0 ? email.slice(atIdx + 1) : "";
    const senderReg = getRegistrableDomain(senderDomain);

    if (!senderDomain) {
      return { findings, suggestedOfficialSite, senderDomain: "", lookalikeMatch: null };
    }

    const domainUrlCheck = analyzeUrl(
      "https://" + senderDomain,
      list,
      Object.assign({}, options, { flagShorteners: false })
    );
    if (domainUrlCheck.details.lookalikeMatch) {
      lookalikeMatch = domainUrlCheck.details.lookalikeMatch;
    }
    if (domainUrlCheck.level !== "safe") {
      for (const r of domainUrlCheck.reasons) {
        findings.push({
          weight: domainUrlCheck.level === "high" ? 38 : 20,
          code: "sender-domain-risk",
          reason: r.replace("This website", "The sender's email domain").replace("This site", "The sender's email domain")
        });
      }
      if (domainUrlCheck.suggestedOfficialSite) {
        suggestedOfficialSite = domainUrlCheck.suggestedOfficialSite;
      }
    }

    const officialForSender = findOfficialBrandForHost(senderDomain, brands);
    if (displayName && !officialForSender) {
      // A. Display name embeds an email or domain that does not match the actual sender domain
      const displayedDomain = extractDomainFromDisplayName(displayName);
      if (displayedDomain && displayedDomain !== senderReg) {
        const displayedBrand = findOfficialBrandForHost(displayedDomain, brands);
        findings.push({
          weight: 40,
          code: "sender-display-name-domain-spoof",
          reason: `The sender's display name shows "${displayedDomain}", but the email actually came from "${senderReg}".`
        });
        if (displayedBrand) {
          suggestedOfficialSite = { name: displayedBrand.name, url: displayedBrand.officialUrl };
        }
      }

      // B. Display name mentions a protected brand name (including homoglyph-normalized)
      const lowerName = safeLower(displayName);
      const normNameL = normalizeHomoglyphs(lowerName, "l");
      const normNameI = normalizeHomoglyphs(lowerName, "i");
      for (const brand of brands) {
        const kwMatch = (brand.keywords || []).some((kw) => {
          const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
          const re = new RegExp(`\\b${escaped}\\b`, "i");
          return re.test(lowerName) || re.test(normNameL) || re.test(normNameI);
        });
        if (kwMatch) {
          if (freeDomains.has(senderReg)) {
            findings.push({
              weight: 38,
              code: "sender-free-email-impersonation",
              reason: `The sender calls themselves "${displayName}", but wrote from a free email account (${senderReg}) instead of an official ${brand.name} address.`
            });
          } else {
            findings.push({
              weight: 34,
              code: "sender-display-name-mismatch",
              reason: `The sender name mentions ${brand.name}, but the email actually came from "${senderReg}".`
            });
          }
          if (!suggestedOfficialSite) {
            suggestedOfficialSite = { name: brand.name, url: brand.officialUrl };
          }
          break;
        }
      }
    }

    if (sender.replyTo) {
      const rtEmail = safeLower(sender.replyTo);
      const rtAt = rtEmail.lastIndexOf("@");
      const rtDomain = rtAt >= 0 ? getRegistrableDomain(rtEmail.slice(rtAt + 1)) : "";
      if (rtDomain && rtDomain !== senderReg) {
        findings.push({
          weight: 22,
          code: "reply-to-mismatch",
          reason: `Replies to this email go to a different domain (${rtDomain}) than the sender (${senderReg}).`
        });
      }
    }

    return { findings, suggestedOfficialSite, senderDomain: senderReg, lookalikeMatch };
  }

  /**
   * Combined full analysis for a web page or Gmail email message.
   */
  function analyze(context, blocklist, options) {
    const ctx = context || {};
    const list = blocklist || DEFAULT_BLOCKLIST;
    const opts = options || {};
    const sensitivityCfg = resolveSensitivityConfig(opts);
    const mode = ctx.mode || (ctx.sender ? "email" : "page");

    let score = 0;
    const weightedReasons = [];
    const seenReasons = new Set();
    const signalCodes = [];
    let suggestedOfficialSite = null;
    let lookalikeMatch = null;
    let urlResult = null;
    let flaggedLinks = [];
    let matchedRules = [];
    let senderDomain = "";

    function add(weight, reason, code) {
      score += weight;
      if (code) signalCodes.push(code);
      if (reason && !seenReasons.has(reason)) {
        seenReasons.add(reason);
        weightedReasons.push({ weight, reason });
      }
    }

    // 0. Check local user allowlist for page host or email sender domain
    if (mode !== "email" && ctx.url) {
      const parsedPage = parseUrl(ctx.url);
      if (parsedPage && !parsedPage.ignored && isHostAllowlisted(parsedPage.url.hostname, opts.allowlist)) {
        const host = safeLower(parsedPage.url.hostname);
        return {
          level: "safe",
          score: 0,
          reasons: [],
          details: {
            mode,
            url: ctx.url,
            hostname: host,
            senderDomain: null,
            senderEmail: null,
            senderName: null,
            allowlisted: true,
            isOfficialBrand: false,
            officialBrand: null,
            lookalikeMatch: null,
            flaggedLinksCount: 0,
            flaggedLinks: [],
            matchedRules: [],
            signalCodes: ["allowlisted"],
            blocklistVersion: list.version || "unknown",
            sensitivityMode: sensitivityCfg.mode,
            bannerTrigger: sensitivityCfg.bannerTrigger,
            shouldShowBanner: false
          },
          suggestedOfficialSite: null
        };
      }
    } else if (mode === "email" && ctx.sender && ctx.sender.email) {
      const em = safeLower(ctx.sender.email);
      const atIdx = em.lastIndexOf("@");
      const sDom = atIdx >= 0 ? getRegistrableDomain(em.slice(atIdx + 1)) : "";
      if (sDom && isHostAllowlisted(sDom, opts.allowlist)) {
        return {
          level: "safe",
          score: 0,
          reasons: [],
          details: {
            mode,
            url: ctx.url || "",
            hostname: sDom,
            senderDomain: sDom,
            senderEmail: ctx.sender.email,
            senderName: ctx.sender.name || null,
            allowlisted: true,
            isOfficialBrand: false,
            officialBrand: null,
            lookalikeMatch: null,
            flaggedLinksCount: 0,
            flaggedLinks: [],
            matchedRules: [],
            signalCodes: ["allowlisted"],
            blocklistVersion: list.version || "unknown",
            sensitivityMode: sensitivityCfg.mode,
            bannerTrigger: sensitivityCfg.bannerTrigger,
            shouldShowBanner: false
          },
          suggestedOfficialSite: null
        };
      }
    }

    // 1. URL analysis
    let pageHost = "";
    if (ctx.url && mode !== "email") {
      urlResult = analyzeUrl(ctx.url, list, opts);
      pageHost = urlResult.details.hostname || "";
      if (urlResult.details.lookalikeMatch) {
        lookalikeMatch = urlResult.details.lookalikeMatch;
      }
      if (urlResult.score > 0) {
        score += urlResult.score;
        urlResult.reasons.forEach((r, idx) => {
          if (!seenReasons.has(r)) {
            seenReasons.add(r);
            weightedReasons.push({ weight: Math.max(15, urlResult.score - idx * 5), reason: r });
          }
        });
        (urlResult.details.signals || []).forEach((s) => signalCodes.push(s.code));
      }
      if (urlResult.suggestedOfficialSite) {
        suggestedOfficialSite = urlResult.suggestedOfficialSite;
      }
    }

    // 2. Gmail sender analysis
    if (mode === "email" && ctx.sender) {
      const senderRes = analyzeSender(ctx.sender, list, opts);
      senderDomain = senderRes.senderDomain;
      if (senderRes.lookalikeMatch && !lookalikeMatch) {
        lookalikeMatch = senderRes.lookalikeMatch;
      }
      for (const f of senderRes.findings) {
        add(f.weight, f.reason, f.code);
      }
      if (senderRes.suggestedOfficialSite && !suggestedOfficialSite) {
        suggestedOfficialSite = senderRes.suggestedOfficialSite;
      }
    }

    // 3. Link mismatch & destination inspection
    if (Array.isArray(ctx.links) && ctx.links.length > 0) {
      const linkRes = analyzeLinks(ctx.links, list, mode === "email" ? "" : pageHost, opts);
      flaggedLinks = linkRes.flaggedLinks;
      if (linkRes.lookalikeMatch && !lookalikeMatch) {
        lookalikeMatch = linkRes.lookalikeMatch;
      }
      let linkScoreAdded = 0;
      for (const f of linkRes.findings) {
        const contribution = Math.min(f.weight, Math.max(0, 65 - linkScoreAdded));
        if (contribution > 0) {
          add(contribution, f.reason, f.code);
          linkScoreAdded += contribution;
        }
      }
      if (linkRes.suggestedOfficialSite && !suggestedOfficialSite) {
        suggestedOfficialSite = linkRes.suggestedOfficialSite;
      }
    }

    // 4. Text heuristics scaled by the active urgency multiplier
    const combinedText = [ctx.title || "", ctx.text || ""].filter(Boolean).join(" — ");
    if (combinedText) {
      const textRes = analyzeText(combinedText, list);
      matchedRules = textRes.matchedRules;

      const isOfficialPage = urlResult && urlResult.details.isOfficialBrand && mode === "page";
      if (!isOfficialPage) {
        const textFindings = textRes.findings;
        const textScoreCap = 65;
        let textScoreAdded = 0;
        for (const f of textFindings) {
          let w = Math.round(f.weight * sensitivityCfg.urgencyMultiplier);
          if (mode === "page" && textFindings.length === 1 && f.weight < 25) {
            w = Math.floor(w * 0.6);
          }
          const contribution = Math.min(w, Math.max(0, textScoreCap - textScoreAdded));
          if (contribution > 0) {
            add(contribution, f.reason, f.code);
            textScoreAdded += contribution;
          }
        }
      }
    }

    // 5. URL shortener paired with urgency cues — advise visiting official site directly
    const shortenerLink = flaggedLinks.find((l) => l && l.issue === "shortener");
    const hasUrgencyCue = matchedRules.some((r) => r && URGENCY_RULE_IDS.has(r.id));
    if (shortenerLink && hasUrgencyCue && !(urlResult && urlResult.details.isOfficialBrand && mode === "page")) {
      add(
        18,
        `This message combines urgent wording with a shortened link (${shortenerLink.actualDomain}) that hides its real destination. Visit the official site directly instead of clicking it.`,
        "shortener-with-urgency"
      );
    }

    // 6. Password field on an already-suspicious/unofficial lookalike page
    if (ctx.hasPasswordField && mode === "page" && urlResult && !urlResult.details.isOfficialBrand && score > 0) {
      add(22, "This page asks for a password even though it shows other warning signs.", "password-on-risky-page");
    }

    // Keep official pages quiet when no bad links exist
    if (urlResult && urlResult.details.isOfficialBrand && mode === "page" && flaggedLinks.length === 0) {
      score = 0;
      weightedReasons.length = 0;
    }

    weightedReasons.sort((a, b) => b.weight - a.weight);
    const reasons = weightedReasons.slice(0, 4).map((item) => item.reason);

    const level = score >= sensitivityCfg.high
      ? "high"
      : score >= sensitivityCfg.suspicious
        ? "suspicious"
        : "safe";

    return {
      level,
      score: Math.min(100, score),
      reasons,
      details: {
        mode,
        url: ctx.url || "",
        hostname: pageHost || senderDomain || "",
        senderDomain: senderDomain || null,
        senderEmail: ctx.sender && ctx.sender.email ? ctx.sender.email : null,
        senderName: ctx.sender && ctx.sender.name ? ctx.sender.name : null,
        isOfficialBrand: Boolean(urlResult && urlResult.details.isOfficialBrand),
        officialBrand: urlResult && urlResult.details.officialBrand ? urlResult.details.officialBrand : null,
        lookalikeMatch,
        flaggedLinksCount: flaggedLinks.length,
        flaggedLinks: flaggedLinks.slice(0, 8),
        matchedRules: matchedRules.slice(0, 8),
        signalCodes: Array.from(new Set(signalCodes)),
        blocklistVersion: list.version || "unknown",
        sensitivityMode: sensitivityCfg.mode,
        bannerTrigger: sensitivityCfg.bannerTrigger,
        shouldShowBanner: shouldShowBanner(level, sensitivityCfg.bannerTrigger),
        appliedThresholds: {
          suspicious: sensitivityCfg.suspicious,
          high: sensitivityCfg.high,
          maxEditDistance: sensitivityCfg.maxEditDistance,
          urgencyThreshold: sensitivityCfg.urgencyThreshold
        }
      },
      suggestedOfficialSite
    };
  }

  return {
    DEFAULT_BLOCKLIST,
    DEFAULT_CUSTOM_SENSITIVITY,
    SENSITIVITY_PRESETS,
    resolveSensitivityConfig,
    shouldShowBanner,
    parseUrl,
    normalizeDomain,
    getRegistrableDomain,
    getMainLabel,
    isIpAddress,
    isHostAllowlisted,
    levenshtein,
    computeSimilarity,
    decodePunycodeLabel,
    decodePunycodeDomain,
    normalizeHomoglyphs,
    inspectUnicodeAndPunycode,
    findBestBrandLookalike,
    unwrapRedirectUrl,
    extractDomainFromText,
    extractDomainFromDisplayName,
    analyzeUrl,
    analyzeLinks,
    analyzeText,
    analyzeSender,
    analyze
  };
});
