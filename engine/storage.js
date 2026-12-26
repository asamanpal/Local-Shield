/**
 * Local Shield — Local-Only Storage Helpers (Allowlist & Report Queue)
 * ---------------------------------------------------------------------
 * Pure, zero-dependency helpers shared by the MV3 service worker and Node.js tests.
 *
 * Privacy contract:
 * - All allowlist entries and report/dismissal logs live strictly in chrome.storage.local.
 * - Nothing is ever uploaded automatically.
 * - Exported JSON reports are sanitized to strip URL query strings, fragments, and credentials.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.PhishGuardStorage = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const STORAGE_KEYS = {
    BLOCKLIST: "pg_blocklist",
    BLOCKLIST_META: "pg_blocklist_meta",
    REMOTE_BLOCKLIST_URL: "pg_remote_blocklist_url",
    SETTINGS: "pg_settings",
    REPORTS: "pg_reports",
    ALLOWLIST: "pg_allowlist"
  };

  const MAX_ALLOWLIST_ENTRIES = 500;
  const MAX_LOCAL_REPORTS = 200;

  function safeLower(str) {
    return typeof str === "string" ? str.trim().toLowerCase() : "";
  }

  /**
   * Normalize a user-supplied domain, URL, or email address into a clean allowlist domain.
   * Returns "" if the input is empty or not a valid domain/IPv4 host.
   */
  function normalizeAllowlistDomain(input) {
    if (typeof input !== "string") return "";
    let raw = input.trim();
    if (!raw || raw.includes(" ") || raw === "*") return "";

    // Reject dangerous non-http schemes explicitly
    if (/^(javascript|data|blob|file|chrome|chrome-extension|about):/i.test(raw)) {
      return "";
    }

    // If an email address is supplied, extract the domain portion
    if (!raw.includes("://") && raw.includes("@")) {
      const parts = raw.split("@");
      raw = parts[parts.length - 1] || "";
    }

    let hostname = "";
    if (/^https?:\/\//i.test(raw)) {
      try {
        hostname = new URL(raw).hostname;
      } catch {
        return "";
      }
    } else {
      // Strip path/query/hash and optional port
      const stripped = raw.split(/[/?#]/)[0].replace(/:\d+$/, "");
      hostname = stripped;
    }

    hostname = safeLower(hostname).replace(/\.+$/, "").replace(/^www\./, "");
    if (!hostname || hostname.length > 253) return "";

    // Allow IPv4 literals only if syntactically valid
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
      const validOctets = hostname.split(".").every((o) => {
        const n = Number(o);
        return Number.isInteger(n) && n >= 0 && n <= 255;
      });
      return validOctets ? hostname : "";
    }

    // Standard domain / IDN punycode validation: must contain at least one dot
    if (!hostname.includes(".")) return "";
    const labels = hostname.split(".");
    const allValid = labels.every((label) => {
      if (!label || label.length > 63) return false;
      if (label.startsWith("-") || label.endsWith("-")) return false;
      return /^[a-z0-9-]+$/i.test(label);
    });

    return allValid ? hostname : "";
  }

  /**
   * Check whether a hostname, URL, or email matches any allowlisted domain
   * (exact match or subdomain match).
   */
  function isDomainAllowlisted(domainOrUrl, allowlist) {
    if (!Array.isArray(allowlist) || allowlist.length === 0) return false;
    const candidate = normalizeAllowlistDomain(domainOrUrl);
    if (!candidate) return false;

    for (const entry of allowlist) {
      const allowed = normalizeAllowlistDomain(entry);
      if (!allowed) continue;
      if (candidate === allowed || candidate.endsWith("." + allowed)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Return a new sorted, deduplicated allowlist containing the normalized domain.
   */
  function addToAllowlist(allowlist, domainOrUrl) {
    const normalized = normalizeAllowlistDomain(domainOrUrl);
    const current = Array.isArray(allowlist)
      ? allowlist.map(normalizeAllowlistDomain).filter(Boolean)
      : [];
    const set = new Set(current);
    if (normalized) {
      set.add(normalized);
    }
    return Array.from(set).sort().slice(0, MAX_ALLOWLIST_ENTRIES);
  }

  /**
   * Return a new allowlist with the specified domain removed.
   */
  function removeFromAllowlist(allowlist, domainOrUrl) {
    const target = normalizeAllowlistDomain(domainOrUrl);
    const current = Array.isArray(allowlist)
      ? allowlist.map(normalizeAllowlistDomain).filter(Boolean)
      : [];
    if (!target) return Array.from(new Set(current)).sort();
    return Array.from(new Set(current.filter((item) => item !== target))).sort();
  }

  /**
   * Strip credentials, query parameters, and hash fragments from a URL
   * before exporting a report so personal tokens/IDs are never shared.
   */
  function sanitizeUrlForExport(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) return "";
    const trimmed = rawUrl.trim();
    if (!/^https?:\/\//i.test(trimmed)) {
      return normalizeAllowlistDomain(trimmed) || "";
    }
    try {
      const parsed = new URL(trimmed);
      return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`.slice(0, 260);
    } catch {
      return normalizeAllowlistDomain(trimmed) || "";
    }
  }

  /**
   * Build a validated, minimal local report / dismissal entry.
   * Valid types: "scam" | "false_positive" | "dismissed"
   */
  function buildReportEntry(payload, nowIso) {
    const src = payload && typeof payload === "object" ? payload : {};
    let type = "scam";
    if (src.type === "false_positive") type = "false_positive";
    else if (src.type === "dismissed") type = "dismissed";

    const rawDomain = typeof src.domain === "string" ? src.domain : "";
    const rawUrl = typeof src.url === "string" ? src.url : "";
    const cleanDomain = normalizeAllowlistDomain(rawDomain) || normalizeAllowlistDomain(rawUrl) || rawDomain.trim().slice(0, 200);

    return {
      id: `rpt_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: typeof nowIso === "string" && nowIso ? nowIso : new Date().toISOString(),
      type,
      url: type === "dismissed" ? "" : rawUrl.slice(0, 500),
      domain: cleanDomain.slice(0, 200),
      riskLevel: typeof src.riskLevel === "string" ? src.riskLevel.slice(0, 24) : "unknown",
      note: typeof src.note === "string" ? src.note.trim().slice(0, 400) : "",
      source: typeof src.source === "string" ? src.source.slice(0, 40) : "popup"
    };
  }

  /**
   * Summarize counts across reported and dismissed local items.
   */
  function getReportStats(reports) {
    const list = Array.isArray(reports) ? reports : [];
    let scam = 0;
    let falsePositive = 0;
    let dismissed = 0;

    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      if (item.type === "false_positive") falsePositive++;
      else if (item.type === "dismissed") dismissed++;
      else scam++;
    }

    return {
      total: scam + falsePositive + dismissed,
      scam,
      falsePositive,
      dismissed
    };
  }

  /**
   * Construct an anonymized, inspectable JSON payload for manual user export.
   * Never uploaded automatically.
   */
  function buildExportableReportsPayload(reports, allowlist, nowIso) {
    const list = Array.isArray(reports) ? reports : [];
    const safeAllowlist = Array.isArray(allowlist)
      ? Array.from(new Set(allowlist.map(normalizeAllowlistDomain).filter(Boolean))).sort()
      : [];

    const exportedReports = list.map((r) => ({
      timestamp: r.timestamp || "",
      type: r.type || "scam",
      domain: normalizeAllowlistDomain(r.domain || "") || (typeof r.domain === "string" ? r.domain.slice(0, 200) : ""),
      sanitizedPath: r.type === "dismissed" ? "" : sanitizeUrlForExport(r.url || ""),
      riskLevel: r.riskLevel || "unknown",
      source: r.source || "unknown",
      note: typeof r.note === "string" ? r.note.slice(0, 400) : ""
    }));

    return {
      schemaVersion: "1.0",
      exportedAt: typeof nowIso === "string" && nowIso ? nowIso : new Date().toISOString(),
      privacyNote: "Exported locally by Local Shield. Query strings, fragments, credentials, and email contents are omitted. Nothing was uploaded.",
      counts: getReportStats(list),
      trustedDomainsCount: safeAllowlist.length,
      reports: exportedReports
    };
  }

  return {
    STORAGE_KEYS,
    MAX_ALLOWLIST_ENTRIES,
    MAX_LOCAL_REPORTS,
    normalizeAllowlistDomain,
    isDomainAllowlisted,
    addToAllowlist,
    removeFromAllowlist,
    sanitizeUrlForExport,
    buildReportEntry,
    getReportStats,
    buildExportableReportsPayload
  };
});
