/**
 * Local Shield — Background Service Worker (Manifest V3)
 * ------------------------------------------------------
 * - Strictly privacy-first: user URLs, emails, and browsing activity never leave the device.
 * - Loads and caches the bundled starter blocklist (data/blocklist.json).
 * - Optionally fetches a public static remote JSON blocklist via an anonymous GET
 *   scheduled with chrome.alarms (every 12 hours), falling back gracefully when offline.
 * - Coordinates real-time navigation checks, live sensitivity settings, and local reports.
 */
/* global importScripts, PhishGuardDetector, PhishGuardBlocklistSync, PhishGuardStorage */
"use strict";

importScripts("../engine/detector.js", "../engine/blocklist-sync.js", "../engine/storage.js");

const STORAGE_KEYS = PhishGuardStorage.STORAGE_KEYS;

const BLOCKLIST_ALARM_NAME = "pg_remote_blocklist_sync";
const MAX_LOCAL_REPORTS = PhishGuardStorage.MAX_LOCAL_REPORTS;

const DEFAULT_CUSTOM_SENSITIVITY = {
  maxEditDistance: 2,
  urgencyThreshold: "medium",
  bannerTrigger: "suspicious"
};

const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  gmailScanningEnabled: true,
  pageScanningEnabled: true,
  sensitivity: "balanced", // "low" | "balanced" | "strict" | "custom"
  customSensitivity: Object.assign({}, DEFAULT_CUSTOM_SENSITIVITY),
  // Optional placeholder setting (disabled by default, stored locally only)
  familyAlertEnabled: false,
  familyAlertContact: ""
};

// In-memory cache mirrored to chrome.storage.session when available
const tabStateCache = new Map();
const dismissedKeysByTab = new Map();
let cachedBlocklist = null;
let cachedSettings = null;
let cachedAllowlist = null;
let syncInFlight = null;

/**
 * Load the packaged local blocklist JSON file (never hits the network).
 */
async function loadPackagedBlocklist() {
  try {
    const url = chrome.runtime.getURL("data/blocklist.json");
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return await response.json();
  } catch (err) {
    console.warn("[Local Shield] Could not read packaged blocklist, using minimal fallback:", err);
    return PhishGuardDetector.DEFAULT_BLOCKLIST;
  }
}

/**
 * Retrieve blocklist sync metadata from chrome.storage.local.
 */
async function getBlocklistMeta() {
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.BLOCKLIST_META]);
    if (stored[STORAGE_KEYS.BLOCKLIST_META]) {
      return stored[STORAGE_KEYS.BLOCKLIST_META];
    }
  } catch {
    // Ignore read error
  }
  return {
    status: "fallback",
    source: "bundled",
    lastFetchedAt: null,
    lastAttemptAt: null,
    remoteUrl: PhishGuardBlocklistSync.DEFAULT_REMOTE_BLOCKLIST_URL,
    version: "1.0.0",
    error: null
  };
}

/**
 * Read the configured remote blocklist URL (defaults to safe empty placeholder constant).
 */
async function getConfiguredRemoteUrl() {
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.REMOTE_BLOCKLIST_URL]);
    const configured = stored[STORAGE_KEYS.REMOTE_BLOCKLIST_URL];
    if (typeof configured === "string" && configured.trim()) {
      return configured.trim();
    }
  } catch {
    // Fall back to default constant
  }
  return PhishGuardBlocklistSync.DEFAULT_REMOTE_BLOCKLIST_URL;
}

/**
 * Build compact summary stats for the popup UI footer.
 */
function summarizeBlocklist(blocklist) {
  const list = blocklist || {};
  return {
    version: list.version || "1.0.0",
    updatedAt: list.updatedAt || null,
    domainsCount: Array.isArray(list.knownPhishingDomains) ? list.knownPhishingDomains.length : 0,
    brandsCount: Array.isArray(list.protectedBrands) ? list.protectedBrands.length : 0,
    tldsCount: Array.isArray(list.suspiciousTlds) ? list.suspiciousTlds.length : 0
  };
}

/**
 * Retrieve cached blocklist from memory or chrome.storage.local, loading
 * the packaged JSON file if missing.
 */
async function getBlocklist(forceBundledReload = false) {
  if (!forceBundledReload && cachedBlocklist) return cachedBlocklist;

  try {
    if (!forceBundledReload) {
      const stored = await chrome.storage.local.get([STORAGE_KEYS.BLOCKLIST]);
      const localBlocklist = stored[STORAGE_KEYS.BLOCKLIST];
      if (localBlocklist && Array.isArray(localBlocklist.protectedBrands)) {
        cachedBlocklist = localBlocklist;
        return cachedBlocklist;
      }
    }

    const packaged = await loadPackagedBlocklist();
    const merged = Object.assign({}, packaged, { cachedAt: new Date().toISOString() });
    await chrome.storage.local.set({ [STORAGE_KEYS.BLOCKLIST]: merged });
    cachedBlocklist = merged;
    return merged;
  } catch (err) {
    console.warn("[Local Shield] Blocklist cache error:", err);
    cachedBlocklist = PhishGuardDetector.DEFAULT_BLOCKLIST;
    return cachedBlocklist;
  }
}

/**
 * Synchronize the remote public static JSON blocklist anonymously, validate schema,
 * merge into the bundled data/blocklist.json, or fall back gracefully.
 */
async function syncBlocklist(options) {
  const opts = options || {};
  if (syncInFlight) return syncInFlight;

  syncInFlight = (async () => {
    const bundled = await loadPackagedBlocklist();
    const remoteUrl = await getConfiguredRemoteUrl();
    const existingMeta = await getBlocklistMeta();

    const outcome = await PhishGuardBlocklistSync.fetchAndMergeRemoteBlocklist({
      remoteUrl,
      bundledList: bundled
    });

    let activeBlocklist;
    if (outcome.ok) {
      activeBlocklist = Object.assign({}, outcome.blocklist, {
        cachedAt: outcome.lastAttemptAt
      });
    } else if (!remoteUrl) {
      // No remote feed configured — stay cleanly on bundled data/blocklist.json
      activeBlocklist = Object.assign({}, bundled, {
        cachedAt: outcome.lastAttemptAt
      });
    } else {
      // Offline/error — preserve previous valid cached list if available, otherwise bundled
      const previous = cachedBlocklist || (await getBlocklist(false));
      activeBlocklist = previous && Array.isArray(previous.protectedBrands)
        ? previous
        : Object.assign({}, bundled, { cachedAt: outcome.lastAttemptAt });
    }

    const meta = {
      status: outcome.status, // "up-to-date" | "fallback" | "error"
      source: outcome.ok ? "remote" : (existingMeta.source === "remote" && !opts.force ? "remote" : "bundled"),
      lastFetchedAt: outcome.ok ? outcome.lastFetchedAt : existingMeta.lastFetchedAt || null,
      lastAttemptAt: outcome.lastAttemptAt,
      remoteUrl: remoteUrl || "",
      version: activeBlocklist.version || "1.0.0",
      error: outcome.error || null
    };

    cachedBlocklist = activeBlocklist;
    await chrome.storage.local.set({
      [STORAGE_KEYS.BLOCKLIST]: activeBlocklist,
      [STORAGE_KEYS.BLOCKLIST_META]: meta
    });

    return {
      ok: true,
      syncSucceeded: outcome.ok,
      blocklist: activeBlocklist,
      blocklistInfo: summarizeBlocklist(activeBlocklist),
      syncMeta: meta
    };
  })().finally(() => {
    syncInFlight = null;
  });

  return syncInFlight;
}

/**
 * Ensure the recurring 12-hour remote blocklist alarm is registered.
 */
async function ensureSyncAlarm() {
  if (!chrome.alarms) return;
  try {
    const existing = await chrome.alarms.get(BLOCKLIST_ALARM_NAME);
    if (!existing) {
      chrome.alarms.create(BLOCKLIST_ALARM_NAME, {
        periodInMinutes: PhishGuardBlocklistSync.SYNC_INTERVAL_MINUTES
      });
    }
  } catch (err) {
    console.warn("[Local Shield] Could not register blocklist alarm:", err);
  }
}

/**
 * Normalize custom sensitivity object safely.
 */
function normalizeCustomSensitivity(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const dist = Number(src.maxEditDistance);
  const maxEditDistance = Number.isFinite(dist)
    ? Math.min(3, Math.max(1, Math.round(dist)))
    : DEFAULT_CUSTOM_SENSITIVITY.maxEditDistance;

  const urgencyThreshold = ["low", "medium", "high"].includes(src.urgencyThreshold)
    ? src.urgencyThreshold
    : DEFAULT_CUSTOM_SENSITIVITY.urgencyThreshold;

  const bannerTrigger = src.bannerTrigger === "high" ? "high" : "suspicious";

  return { maxEditDistance, urgencyThreshold, bannerTrigger };
}

/**
 * Normalize complete settings object (keeps backward compatibility with "relaxed" -> "low").
 */
function normalizeSettings(raw) {
  const merged = Object.assign({}, DEFAULT_SETTINGS, raw || {});
  merged.protectionEnabled = Boolean(merged.protectionEnabled);
  merged.gmailScanningEnabled = Boolean(merged.gmailScanningEnabled);
  merged.pageScanningEnabled = Boolean(merged.pageScanningEnabled);
  merged.familyAlertEnabled = Boolean(merged.familyAlertEnabled);
  merged.familyAlertContact = typeof merged.familyAlertContact === "string"
    ? merged.familyAlertContact.trim().slice(0, 120)
    : "";

  let mode = typeof merged.sensitivity === "string" ? merged.sensitivity.toLowerCase() : "balanced";
  if (mode === "relaxed") mode = "low";
  merged.sensitivity = ["low", "balanced", "strict", "custom"].includes(mode) ? mode : "balanced";
  merged.customSensitivity = normalizeCustomSensitivity(merged.customSensitivity);
  return merged;
}

/**
 * Retrieve local-only user settings.
 */
async function getSettings() {
  if (cachedSettings) return cachedSettings;
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.SETTINGS]);
    cachedSettings = normalizeSettings(stored[STORAGE_KEYS.SETTINGS]);
    return cachedSettings;
  } catch {
    return normalizeSettings(DEFAULT_SETTINGS);
  }
}

/**
 * Update and persist user settings locally.
 */
async function updateSettings(patch) {
  const current = await getSettings();
  const nextRaw = Object.assign({}, current, patch || {});
  if (patch && patch.customSensitivity) {
    nextRaw.customSensitivity = Object.assign(
      {},
      current.customSensitivity,
      patch.customSensitivity
    );
  }
  const next = normalizeSettings(nextRaw);
  await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: next });
  cachedSettings = next;
  return next;
}

function buildDetectorOptions(settings, allowlist) {
  return {
    sensitivity: settings.sensitivity,
    customSensitivity: settings.customSensitivity,
    allowlist: Array.isArray(allowlist) ? allowlist : []
  };
}

/**
 * Retrieve local-only trusted domains allowlist from chrome.storage.local.
 */
async function getAllowlist() {
  if (Array.isArray(cachedAllowlist)) return cachedAllowlist;
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.ALLOWLIST]);
    const list = Array.isArray(stored[STORAGE_KEYS.ALLOWLIST])
      ? stored[STORAGE_KEYS.ALLOWLIST].map(PhishGuardStorage.normalizeAllowlistDomain).filter(Boolean)
      : [];
    cachedAllowlist = Array.from(new Set(list)).sort();
    return cachedAllowlist;
  } catch {
    cachedAllowlist = [];
    return cachedAllowlist;
  }
}

async function addAllowlistDomain(domainOrUrl) {
  const normalized = PhishGuardStorage.normalizeAllowlistDomain(domainOrUrl);
  if (!normalized) {
    return { ok: false, error: "Please enter a valid domain name (e.g. example.com)." };
  }
  const current = await getAllowlist();
  const next = PhishGuardStorage.addToAllowlist(current, normalized);
  await chrome.storage.local.set({ [STORAGE_KEYS.ALLOWLIST]: next });
  cachedAllowlist = next;
  return { ok: true, domain: normalized, allowlist: next };
}

async function removeAllowlistDomain(domainOrUrl) {
  const current = await getAllowlist();
  const next = PhishGuardStorage.removeFromAllowlist(current, domainOrUrl);
  await chrome.storage.local.set({ [STORAGE_KEYS.ALLOWLIST]: next });
  cachedAllowlist = next;
  return { ok: true, allowlist: next };
}

/**
 * Persist per-tab risk state in memory and chrome.storage.session.
 */
async function saveTabState(tabId, state) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const record = Object.assign({ updatedAt: Date.now() }, state);
  tabStateCache.set(tabId, record);

  if (chrome.storage.session) {
    try {
      await chrome.storage.session.set({ [`pg_tab_${tabId}`]: record });
    } catch {
      // Non-fatal if session storage quota is exceeded
    }
  }
}

async function getTabState(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return null;
  if (tabStateCache.has(tabId)) return tabStateCache.get(tabId);

  if (chrome.storage.session) {
    try {
      const key = `pg_tab_${tabId}`;
      const stored = await chrome.storage.session.get([key]);
      if (stored[key]) {
        tabStateCache.set(tabId, stored[key]);
        return stored[key];
      }
    } catch {
      return null;
    }
  }
  return null;
}

async function clearTabState(tabId) {
  tabStateCache.delete(tabId);
  dismissedKeysByTab.delete(tabId);
  if (chrome.storage.session) {
    try {
      await chrome.storage.session.remove([`pg_tab_${tabId}`]);
    } catch {
      // Ignore cleanup errors
    }
  }
}

/**
 * Update the toolbar extension badge for a tab.
 * Respects bannerTrigger so "high only" mode stays quiet on suspicious pages.
 */
async function updateBadge(tabId, result, protectionEnabled) {
  if (typeof tabId !== "number" || tabId < 0) return;
  try {
    const showWarning = result && (
      result.details && typeof result.details.shouldShowBanner === "boolean"
        ? result.details.shouldShowBanner
        : result.level !== "safe"
    );

    if (!protectionEnabled || !result || result.level === "safe" || !showWarning) {
      await chrome.action.setBadgeText({ tabId, text: "" });
      return;
    }
    if (result.level === "high") {
      await chrome.action.setBadgeText({ tabId, text: "!!" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#b91c1c" });
      await chrome.action.setBadgeTextColor?.({ tabId, color: "#ffffff" });
    } else if (result.level === "suspicious") {
      await chrome.action.setBadgeText({ tabId, text: "!" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#b45309" });
      await chrome.action.setBadgeTextColor?.({ tabId, color: "#ffffff" });
    }
  } catch {
    // Tab may have already closed
  }
}

function isHttpUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function markDismissed(tabId, dismissKey) {
  if (typeof tabId !== "number" || !dismissKey) return;
  let set = dismissedKeysByTab.get(tabId);
  if (!set) {
    set = new Set();
    dismissedKeysByTab.set(tabId, set);
  }
  set.add(dismissKey);
}

function isDismissed(tabId, dismissKey) {
  const set = dismissedKeysByTab.get(tabId);
  return Boolean(set && dismissKey && set.has(dismissKey));
}

/**
 * Run a navigation-time URL check before or as the page loads.
 */
async function handleNavigationCheck(tabId, url) {
  if (typeof tabId !== "number" || tabId < 0) return;

  const settings = await getSettings();
  if (!settings.protectionEnabled || !settings.pageScanningEnabled) {
    await updateBadge(tabId, null, false);
    return;
  }

  if (!isHttpUrl(url)) {
    const systemState = {
      url,
      mode: "system",
      level: "safe",
      score: 0,
      reasons: [],
      details: { ignored: true, hostname: "", shouldShowBanner: false },
      suggestedOfficialSite: null
    };
    await saveTabState(tabId, systemState);
    await updateBadge(tabId, systemState, settings.protectionEnabled);
    return;
  }

  const [blocklist, allowlist] = await Promise.all([getBlocklist(), getAllowlist()]);
  const result = PhishGuardDetector.analyzeUrl(url, blocklist, buildDetectorOptions(settings, allowlist));

  const prev = await getTabState(tabId);
  if (prev && prev.url !== url) {
    dismissedKeysByTab.delete(tabId);
  }

  const state = Object.assign({ url, mode: "page", source: "navigation" }, result);
  await saveTabState(tabId, state);
  await updateBadge(tabId, state, settings.protectionEnabled);
}

/**
 * Append a local-only "Report Scam", "False Positive", or "Dismissed" entry.
 */
async function saveLocalReport(payload) {
  const stored = await chrome.storage.local.get([STORAGE_KEYS.REPORTS]);
  const existing = Array.isArray(stored[STORAGE_KEYS.REPORTS]) ? stored[STORAGE_KEYS.REPORTS] : [];

  const entry = PhishGuardStorage.buildReportEntry(payload);
  const next = [entry, ...existing].slice(0, MAX_LOCAL_REPORTS);
  await chrome.storage.local.set({ [STORAGE_KEYS.REPORTS]: next });
  const stats = PhishGuardStorage.getReportStats(next);
  return { entry, totalCount: stats.total, reportStats: stats };
}

/**
 * Extension lifecycle hooks
 */
chrome.runtime.onInstalled.addListener(async () => {
  const existing = await chrome.storage.local.get([STORAGE_KEYS.SETTINGS]);
  if (!existing[STORAGE_KEYS.SETTINGS]) {
    await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: DEFAULT_SETTINGS });
    cachedSettings = normalizeSettings(DEFAULT_SETTINGS);
  }

  // Ensure bundled list is loaded immediately
  const bundled = await loadPackagedBlocklist();
  const merged = Object.assign({}, bundled, { cachedAt: new Date().toISOString() });
  await chrome.storage.local.set({ [STORAGE_KEYS.BLOCKLIST]: merged });
  cachedBlocklist = merged;

  await ensureSyncAlarm();

  // Non-blocking remote sync if configured and stale
  syncBlocklist({ force: false }).catch(() => {});
});

chrome.runtime.onStartup.addListener(async () => {
  await getSettings();
  await getBlocklist(false);
  await ensureSyncAlarm();

  const meta = await getBlocklistMeta();
  if (PhishGuardBlocklistSync.isSyncStale(meta)) {
    syncBlocklist({ force: false }).catch(() => {});
  }
});

// Scheduled 12-hour anonymous blocklist fetch
if (chrome.alarms) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === BLOCKLIST_ALARM_NAME) {
      syncBlocklist({ force: true }).catch(() => {});
    }
  });
}

// Keep in-memory caches synced whenever settings/blocklist change locally
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;
    if (changes[STORAGE_KEYS.SETTINGS]) {
      cachedSettings = normalizeSettings(changes[STORAGE_KEYS.SETTINGS].newValue);
    }
    if (changes[STORAGE_KEYS.BLOCKLIST]) {
      cachedBlocklist = changes[STORAGE_KEYS.BLOCKLIST].newValue || null;
    }
    if (changes[STORAGE_KEYS.ALLOWLIST]) {
      const next = changes[STORAGE_KEYS.ALLOWLIST].newValue;
      cachedAllowlist = Array.isArray(next)
        ? Array.from(new Set(next.map(PhishGuardStorage.normalizeAllowlistDomain).filter(Boolean))).sort()
        : [];
    }
  });
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  handleNavigationCheck(details.tabId, details.url);
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  handleNavigationCheck(details.tabId, details.url);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearTabState(tabId);
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab && isHttpUrl(tab.url)) {
    const existing = await getTabState(tabId);
    if (!existing) {
      await handleNavigationCheck(tabId, tab.url);
    }
  }
});

/**
 * Message router for content scripts and popup UI
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) return false;

  (async () => {
    const tabId = sender.tab ? sender.tab.id : message.tabId;

    switch (message.type) {
      case "GET_BLOCKLIST_AND_SETTINGS": {
        const [blocklist, settings, syncMeta, allowlist] = await Promise.all([
          getBlocklist(),
          getSettings(),
          getBlocklistMeta(),
          getAllowlist()
        ]);
        const navState = typeof tabId === "number" ? await getTabState(tabId) : null;
        sendResponse({ ok: true, blocklist, settings, syncMeta, allowlist, navState });
        return;
      }

      case "ANALYZE_CONTEXT": {
        const [blocklist, settings, allowlist] = await Promise.all([
          getBlocklist(),
          getSettings(),
          getAllowlist()
        ]);
        const ctx = message.context || {};

        if (!settings.protectionEnabled) {
          if (typeof tabId === "number") await updateBadge(tabId, null, false);
          sendResponse({
            ok: true,
            disabled: true,
            result: { level: "safe", score: 0, reasons: [], details: { shouldShowBanner: false } }
          });
          return;
        }

        if (ctx.mode === "email" && !settings.gmailScanningEnabled) {
          sendResponse({
            ok: true,
            disabled: true,
            result: { level: "safe", score: 0, reasons: [], details: { shouldShowBanner: false } }
          });
          return;
        }

        if (ctx.mode === "page" && !settings.pageScanningEnabled) {
          sendResponse({
            ok: true,
            disabled: true,
            result: { level: "safe", score: 0, reasons: [], details: { shouldShowBanner: false } }
          });
          return;
        }

        const result = PhishGuardDetector.analyze(
          ctx,
          blocklist,
          buildDetectorOptions(settings, allowlist)
        );

        const dismissKey = message.dismissKey || ctx.url || "";
        const dismissed = typeof tabId === "number" ? isDismissed(tabId, dismissKey) : false;

        if (typeof tabId === "number") {
          const state = Object.assign(
            {
              url: ctx.url || (sender.tab ? sender.tab.url : ""),
              mode: ctx.mode || "page",
              source: ctx.mode === "email" ? "gmail" : "content",
              dismissed,
              subject: ctx.title || ""
            },
            result
          );
          await saveTabState(tabId, state);
          await updateBadge(tabId, state, settings.protectionEnabled);
        }

        sendResponse({ ok: true, result, dismissed });
        return;
      }

      case "RESET_EMAIL_STATE": {
        if (typeof tabId === "number") {
          const url = sender.tab ? sender.tab.url : "https://mail.google.com";
          const safeState = {
            url,
            mode: "page",
            source: "gmail-inbox",
            level: "safe",
            score: 0,
            reasons: [],
            details: {
              hostname: "mail.google.com",
              isOfficialBrand: true,
              officialBrand: "Google",
              shouldShowBanner: false
            },
            suggestedOfficialSite: null
          };
          await saveTabState(tabId, safeState);
          await updateBadge(tabId, safeState, true);
        }
        sendResponse({ ok: true });
        return;
      }

      case "DISMISS_ALERT": {
        let shouldLogDismiss = false;
        if (typeof tabId === "number") {
          shouldLogDismiss = !isDismissed(tabId, message.dismissKey);
          markDismissed(tabId, message.dismissKey);
          const current = await getTabState(tabId);
          if (current) {
            current.dismissed = true;
            await saveTabState(tabId, current);
          }
          if (shouldLogDismiss && (message.domain || (current && current.details && (current.details.senderDomain || current.details.hostname)))) {
            await saveLocalReport({
              type: "dismissed",
              domain: message.domain || (current && current.details && (current.details.senderDomain || current.details.hostname)) || "",
              riskLevel: message.riskLevel || (current && current.level) || "unknown",
              note: "",
              source: message.source || "banner-dismiss"
            });
          }
        }
        sendResponse({ ok: true });
        return;
      }

      case "GET_TAB_STATUS": {
        const [settings, blocklist, syncMeta, allowlist, remoteFeedUrl] = await Promise.all([
          getSettings(),
          getBlocklist(),
          getBlocklistMeta(),
          getAllowlist(),
          getConfiguredRemoteUrl()
        ]);
        const storedReports = await chrome.storage.local.get([STORAGE_KEYS.REPORTS]);
        const reports = Array.isArray(storedReports[STORAGE_KEYS.REPORTS]) ? storedReports[STORAGE_KEYS.REPORTS] : [];
        const reportStats = PhishGuardStorage.getReportStats(reports);

        let activeTab = null;
        if (typeof message.tabId === "number") {
          activeTab = { id: message.tabId, url: message.tabUrl || "" };
        } else {
          const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
          activeTab = tabs[0] || null;
        }

        let status = activeTab ? await getTabState(activeTab.id) : null;
        if (!status && activeTab && isHttpUrl(activeTab.url)) {
          const quickResult = PhishGuardDetector.analyzeUrl(
            activeTab.url,
            blocklist,
            buildDetectorOptions(settings, allowlist)
          );
          status = Object.assign({ url: activeTab.url, mode: "page", source: "popup-check" }, quickResult);
          await saveTabState(activeTab.id, status);
        } else if (!status && activeTab) {
          status = {
            url: activeTab.url || "",
            mode: "system",
            level: "safe",
            score: 0,
            reasons: [],
            details: { ignored: true, hostname: "", shouldShowBanner: false },
            suggestedOfficialSite: null
          };
        }

        sendResponse({
          ok: true,
          status,
          settings,
          blocklistInfo: summarizeBlocklist(blocklist),
          syncMeta,
          remoteFeedUrl: remoteFeedUrl || "",
          allowlist,
          reportsCount: reportStats.total,
          reportStats
        });
        return;
      }

      case "UPDATE_SETTINGS": {
        const updated = await updateSettings(message.patch);
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const activeTab = tabs[0];
        let refreshedStatus = null;
        if (activeTab) {
          if (!updated.protectionEnabled) {
            await updateBadge(activeTab.id, null, false);
          } else if (isHttpUrl(activeTab.url)) {
            await handleNavigationCheck(activeTab.id, activeTab.url);
            refreshedStatus = await getTabState(activeTab.id);
          }
        }
        sendResponse({ ok: true, settings: updated, status: refreshedStatus });
        return;
      }

      case "SUBMIT_REPORT": {
        const saved = await saveLocalReport(message.report || {});
        sendResponse({
          ok: true,
          report: saved.entry,
          reportsCount: saved.totalCount,
          reportStats: saved.reportStats
        });
        return;
      }

      case "GET_REPORTS": {
        const stored = await chrome.storage.local.get([STORAGE_KEYS.REPORTS]);
        const reports = Array.isArray(stored[STORAGE_KEYS.REPORTS]) ? stored[STORAGE_KEYS.REPORTS] : [];
        sendResponse({
          ok: true,
          reports,
          reportStats: PhishGuardStorage.getReportStats(reports)
        });
        return;
      }

      case "EXPORT_REPORTS": {
        const [stored, allowlist] = await Promise.all([
          chrome.storage.local.get([STORAGE_KEYS.REPORTS]),
          getAllowlist()
        ]);
        const reports = Array.isArray(stored[STORAGE_KEYS.REPORTS]) ? stored[STORAGE_KEYS.REPORTS] : [];
        const payload = PhishGuardStorage.buildExportableReportsPayload(reports, allowlist);
        sendResponse({ ok: true, payload });
        return;
      }

      case "CLEAR_REPORTS": {
        await chrome.storage.local.set({ [STORAGE_KEYS.REPORTS]: [] });
        sendResponse({
          ok: true,
          reportsCount: 0,
          reportStats: PhishGuardStorage.getReportStats([])
        });
        return;
      }

      case "GET_ALLOWLIST": {
        const allowlist = await getAllowlist();
        sendResponse({ ok: true, allowlist });
        return;
      }

      case "ADD_ALLOWLIST_DOMAIN": {
        const added = await addAllowlistDomain(message.domain || "");
        if (!added.ok) {
          sendResponse(added);
          return;
        }
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const activeTab = tabs[0];
        let refreshedStatus = null;
        if (activeTab && isHttpUrl(activeTab.url)) {
          await handleNavigationCheck(activeTab.id, activeTab.url);
          refreshedStatus = await getTabState(activeTab.id);
        }
        sendResponse({ ok: true, domain: added.domain, allowlist: added.allowlist, status: refreshedStatus });
        return;
      }

      case "REMOVE_ALLOWLIST_DOMAIN": {
        const removed = await removeAllowlistDomain(message.domain || "");
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const activeTab = tabs[0];
        let refreshedStatus = null;
        if (activeTab && isHttpUrl(activeTab.url)) {
          await handleNavigationCheck(activeTab.id, activeTab.url);
          refreshedStatus = await getTabState(activeTab.id);
        }
        sendResponse({ ok: true, allowlist: removed.allowlist, status: refreshedStatus });
        return;
      }

      case "SET_BLOCKLIST_FEED_URL": {
        const check = PhishGuardBlocklistSync.validateFeedUrlConfig(message.url || "");
        if (!check.valid) {
          sendResponse({ ok: false, error: check.error });
          return;
        }
        await chrome.storage.local.set({ [STORAGE_KEYS.REMOTE_BLOCKLIST_URL]: check.url });
        // Update sync metadata right away when cleared to revert cleanly to local list
        if (!check.url) {
          const bundled = await loadPackagedBlocklist();
          const merged = Object.assign({}, bundled, { cachedAt: new Date().toISOString() });
          const meta = {
            status: "fallback",
            source: "bundled",
            lastFetchedAt: null,
            lastAttemptAt: new Date().toISOString(),
            remoteUrl: "",
            version: bundled.version || "1.0.0",
            error: "No remote blocklist URL configured. Using bundled local list."
          };
          cachedBlocklist = merged;
          await chrome.storage.local.set({
            [STORAGE_KEYS.BLOCKLIST]: merged,
            [STORAGE_KEYS.BLOCKLIST_META]: meta
          });
          sendResponse({
            ok: true,
            remoteFeedUrl: "",
            blocklistInfo: summarizeBlocklist(merged),
            syncMeta: meta
          });
          return;
        }
        sendResponse({ ok: true, remoteFeedUrl: check.url });
        return;
      }

      case "SYNC_BLOCKLIST":
      case "SYNC_BLOCKLIST_NOW":
      case "REFRESH_BLOCKLIST": {
        const syncResult = await syncBlocklist({ force: true });
        sendResponse({
          ok: true,
          syncSucceeded: syncResult.syncSucceeded,
          blocklistInfo: syncResult.blocklistInfo,
          syncMeta: syncResult.syncMeta
        });
        return;
      }

      default:
        sendResponse({ ok: false, error: "Unknown message type" });
    }
  })().catch((err) => {
    console.warn("[Local Shield] Message handling error:", err);
    sendResponse({ ok: false, error: String(err && err.message ? err.message : err) });
  });

  return true;
});
