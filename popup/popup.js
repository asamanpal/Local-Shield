/**
 * Local Shield — Extension Popup Script
 * ---------------------------------------
 * Strictly local: reads status, updates settings, and stores reports
 * exclusively via chrome.runtime messages & chrome.storage.local.
 */
(function () {
  "use strict";

  const statusCard = document.getElementById("statusCard");
  const statusIcon = document.getElementById("statusIcon");
  const statusTitle = document.getElementById("statusTitle");
  const statusTarget = document.getElementById("statusTarget");
  const statusDesc = document.getElementById("statusDesc");
  const statusReasons = document.getElementById("statusReasons");
  const statusActionRow = document.getElementById("statusActionRow");
  const verifyOfficialBtn = document.getElementById("verifyOfficialBtn");
  const trustCurrentBtn = document.getElementById("trustCurrentBtn");

  const toggleProtection = document.getElementById("toggleProtection");
  const togglePages = document.getElementById("togglePages");
  const toggleGmail = document.getElementById("toggleGmail");
  const sensitivitySelect = document.getElementById("sensitivitySelect");
  const sensitivityCaption = document.getElementById("sensitivityCaption");
  const customSensitivityBox = document.getElementById("customSensitivityBox");
  const customEditDist = document.getElementById("customEditDist");
  const customUrgencyThreshold = document.getElementById("customUrgencyThreshold");
  const customBannerTrigger = document.getElementById("customBannerTrigger");
  const feedUrlInput = document.getElementById("feedUrlInput");
  const saveFeedUrlBtn = document.getElementById("saveFeedUrlBtn");
  const feedUrlFeedback = document.getElementById("feedUrlFeedback");
  const allowlistCount = document.getElementById("allowlistCount");
  const toggleAllowlistBtn = document.getElementById("toggleAllowlistBtn");
  const allowlistPanel = document.getElementById("allowlistPanel");
  const allowlistInput = document.getElementById("allowlistInput");
  const addAllowlistBtn = document.getElementById("addAllowlistBtn");
  const allowlistFeedback = document.getElementById("allowlistFeedback");
  const allowlistList = document.getElementById("allowlistList");
  const toggleFamilyAlert = document.getElementById("toggleFamilyAlert");
  const familyAlertBox = document.getElementById("familyAlertBox");
  const familyContactInput = document.getElementById("familyContactInput");
  const saveFamilyBtn = document.getElementById("saveFamilyBtn");
  const familyNote = document.getElementById("familyNote");

  const reportForm = document.getElementById("reportForm");
  const reportTargetInput = document.getElementById("reportTargetInput");
  const reportNoteInput = document.getElementById("reportNoteInput");
  const reportFeedback = document.getElementById("reportFeedback");
  const reportsCount = document.getElementById("reportsCount");
  const reportStatsSummary = document.getElementById("reportStatsSummary");
  const toggleReportsBtn = document.getElementById("toggleReportsBtn");
  const reportsPanel = document.getElementById("reportsPanel");
  const reportsList = document.getElementById("reportsList");
  const exportReportsBtn = document.getElementById("exportReportsBtn");
  const clearReportsBtn = document.getElementById("clearReportsBtn");

  const blocklistMeta = document.getElementById("blocklistMeta");
  const syncStatusPill = document.getElementById("syncStatusPill");
  const syncTimestamp = document.getElementById("syncTimestamp");
  const refreshBlocklistBtn = document.getElementById("refreshBlocklistBtn");

  const SENSITIVITY_CAPTIONS = {
    low: "Low shows fewer alerts — only flags strong lookalikes and clear scam tactics.",
    balanced: "Balanced catches common lookalikes and scam cues while staying quiet on genuine sites.",
    strict: "Strict warns earlier on subtle wording, urgent cues, and close lookalike domains.",
    custom: "Custom lets you tune lookalike distance, urgency threshold, and banner behavior below."
  };

  let activeTab = null;
  let currentStatus = null;

  function sendMessage(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (response) => {
        if (chrome.runtime.lastError) {
          resolve(null);
          return;
        }
        resolve(response || null);
      });
    });
  }

  function renderStatus(status, settings) {
    currentStatus = status;
    statusCard.classList.remove("status-safe", "status-suspicious", "status-high", "status-neutral");
    const oldPill = statusCard.querySelector(".lookalike-pill");
    if (oldPill) oldPill.remove();
    statusReasons.textContent = "";
    statusReasons.hidden = true;
    statusActionRow.hidden = true;
    verifyOfficialBtn.hidden = true;
    trustCurrentBtn.hidden = true;

    if (!settings || !settings.protectionEnabled) {
      statusCard.classList.add("status-neutral");
      statusIcon.textContent = "❚❚";
      statusTitle.textContent = "Protection is paused";
      statusTarget.textContent = "";
      statusDesc.textContent = "Turn on Protection Active below to resume local scam checks.";
      return;
    }

    if (!status || status.mode === "system" || (status.details && status.details.ignored)) {
      statusCard.classList.add("status-neutral");
      statusIcon.textContent = "i";
      statusTitle.textContent = "Browser system page";
      statusTarget.textContent = "";
      statusDesc.textContent = "Built-in browser pages aren't scanned. Open any website or Gmail message to check it locally.";
      return;
    }

    const hostLabel = (status.details && (status.details.senderDomain || status.details.hostname)) || status.url || "";
    const isEmail = status.mode === "email";
    statusTarget.textContent = isEmail && status.details && status.details.senderEmail
      ? `Email sender: ${status.details.senderEmail}`
      : hostLabel;

    if (status.level === "high") {
      statusCard.classList.add("status-high");
      statusIcon.textContent = "!";
      statusTitle.textContent = isEmail ? "Possible scam email detected" : "High-risk website detected";
      statusDesc.textContent = "Be careful before clicking links, logging in, or sharing codes.";
    } else if (status.level === "suspicious") {
      statusCard.classList.add("status-suspicious");
      statusIcon.textContent = "?";
      statusTitle.textContent = isEmail ? "Double-check this email" : "Double-check this website";
      statusDesc.textContent = "A few details look unusual. Verify directly before taking action.";
    } else {
      statusCard.classList.add("status-safe");
      statusIcon.textContent = "✓";
      if (status.details && status.details.allowlisted) {
        statusTitle.textContent = "Trusted domain (allowlisted)";
        statusDesc.textContent = "Warnings are silenced for this domain by your local allowlist.";
      } else if (status.details && status.details.officialBrand) {
        statusTitle.textContent = `Looks safe — Official ${status.details.officialBrand}`;
        statusDesc.textContent = "Checked locally on your device. Zero data left your browser.";
      } else {
        statusTitle.textContent = isEmail ? "This email looks safe" : "No warning signs found";
        statusDesc.textContent = "Checked locally on your device. Zero data left your browser.";
      }
    }

    if (Array.isArray(status.reasons) && status.reasons.length > 0) {
      status.reasons.forEach((reason) => {
        const li = document.createElement("li");
        li.textContent = reason;
        statusReasons.appendChild(li);
      });
      statusReasons.hidden = false;
    }

    if (status.details && status.details.lookalikeMatch && status.level !== "safe") {
      const lm = status.details.lookalikeMatch;
      const pct = typeof lm.similarity === "number" ? `${Math.round(lm.similarity * 100)}% similar` : "";
      const distText = typeof lm.editDistance === "number" && lm.editDistance > 0
        ? `${lm.editDistance} char${lm.editDistance === 1 ? "" : "s"} off`
        : "";
      const metaParts = [distText, pct].filter(Boolean).join(", ");
      const pill = document.createElement("div");
      pill.className = "lookalike-pill";
      pill.textContent = `Resembles ${lm.brand} (${lm.officialDomain})${metaParts ? ` — ${metaParts}` : ""}`;
      statusReasons.parentNode.insertBefore(pill, statusActionRow);
    }

    let hasAction = false;
    if (status.suggestedOfficialSite && status.suggestedOfficialSite.url && status.level !== "safe") {
      verifyOfficialBtn.textContent = `Verify Official ${status.suggestedOfficialSite.name}`;
      verifyOfficialBtn.onclick = () => {
        chrome.tabs.create({ url: status.suggestedOfficialSite.url });
      };
      verifyOfficialBtn.hidden = false;
      hasAction = true;
    }

    if (hostLabel && status.level !== "safe") {
      trustCurrentBtn.textContent = `Trust ${hostLabel}`;
      trustCurrentBtn.onclick = async () => {
        trustCurrentBtn.disabled = true;
        const added = await sendMessage({ type: "ADD_ALLOWLIST_DOMAIN", domain: hostLabel });
        trustCurrentBtn.disabled = false;
        if (added && added.ok) {
          renderAllowlist(added.allowlist);
          renderStatus(added.status || currentStatus, currentSettings);
        }
      };
      trustCurrentBtn.hidden = false;
      hasAction = true;
    }

    statusActionRow.hidden = !hasAction;
  }

  let currentSettings = null;

  function renderSettings(settings) {
    if (!settings) return;
    currentSettings = settings;
    const enabled = Boolean(settings.protectionEnabled);
    toggleProtection.checked = enabled;
    togglePages.checked = Boolean(settings.pageScanningEnabled);
    toggleGmail.checked = Boolean(settings.gmailScanningEnabled);
    togglePages.disabled = !enabled;
    toggleGmail.disabled = !enabled;

    let mode = settings.sensitivity || "balanced";
    if (mode === "relaxed") mode = "low";
    sensitivitySelect.value = mode;
    sensitivitySelect.disabled = !enabled;
    sensitivityCaption.textContent = SENSITIVITY_CAPTIONS[mode] || SENSITIVITY_CAPTIONS.balanced;

    const showCustom = mode === "custom";
    customSensitivityBox.hidden = !showCustom;

    const custom = settings.customSensitivity || {};
    customEditDist.value = String(custom.maxEditDistance || 2);
    customUrgencyThreshold.value = custom.urgencyThreshold || "medium";
    customBannerTrigger.value = custom.bannerTrigger || "suspicious";
    customEditDist.disabled = !enabled;
    customUrgencyThreshold.disabled = !enabled;
    customBannerTrigger.disabled = !enabled;

    toggleFamilyAlert.checked = Boolean(settings.familyAlertEnabled);
    familyAlertBox.hidden = !settings.familyAlertEnabled;
    familyContactInput.value = settings.familyAlertContact || "";
  }

  function formatTimestamp(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleString([], {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  }

  function renderReportStats(stats) {
    const s = stats || { total: 0, scam: 0, falsePositive: 0, dismissed: 0 };
    reportsCount.textContent = String(s.total || 0);
    reportStatsSummary.textContent =
      `Reported: ${s.scam || 0} scam · ${s.falsePositive || 0} false positive · ${s.dismissed || 0} dismissed`;
  }

  function renderAllowlist(list) {
    const items = Array.isArray(list) ? list : [];
    allowlistCount.textContent = String(items.length);
    allowlistList.textContent = "";

    if (items.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No trusted domains added yet.";
      allowlistList.appendChild(li);
      return;
    }

    items.forEach((domain) => {
      const li = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = domain;

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "link-btn danger-link";
      removeBtn.textContent = "Remove";
      removeBtn.setAttribute("aria-label", `Remove ${domain} from trusted domains`);
      removeBtn.addEventListener("click", async () => {
        const resp = await sendMessage({ type: "REMOVE_ALLOWLIST_DOMAIN", domain });
        if (resp && resp.ok) {
          renderAllowlist(resp.allowlist);
          if (resp.status) renderStatus(resp.status, currentSettings);
        }
      });

      li.appendChild(name);
      li.appendChild(removeBtn);
      allowlistList.appendChild(li);
    });
  }

  function renderBlocklistMeta(info, syncMeta) {
    if (info) {
      blocklistMeta.textContent = `List v${info.version} · ${info.domainsCount} domains · ${info.brandsCount} brands`;
    }

    syncStatusPill.classList.remove("sync-up-to-date", "sync-fallback", "sync-error");
    const status = (syncMeta && syncMeta.status) || "fallback";
    const lastIso = syncMeta && syncMeta.lastFetchedAt ? syncMeta.lastFetchedAt : "";
    const when = formatTimestamp(lastIso);
    syncTimestamp.title = lastIso || "";

    if (status === "up-to-date") {
      syncStatusPill.classList.add("sync-up-to-date");
      syncStatusPill.textContent = "Up-to-date";
      syncTimestamp.textContent = when ? `Last synced: ${when}` : "Synced from remote feed";
    } else if (status === "error") {
      syncStatusPill.classList.add("sync-error");
      syncStatusPill.textContent = "Error";
      const reason = (syncMeta && syncMeta.error) || "Sync failed — using local list";
      syncTimestamp.textContent = when ? `${reason} (last good: ${when})` : reason;
    } else {
      syncStatusPill.classList.add("sync-fallback");
      syncStatusPill.textContent = "Local fallback";
      const reason = (syncMeta && syncMeta.error) || "Using bundled local blocklist";
      syncTimestamp.textContent = when ? `Last good: ${when} — ${reason}` : reason;
    }
  }

  async function refreshReportsList() {
    const resp = await sendMessage({ type: "GET_REPORTS" });
    reportsList.textContent = "";
    const reports = resp && Array.isArray(resp.reports) ? resp.reports : [];
    renderReportStats(resp && resp.reportStats ? resp.reportStats : { total: reports.length, scam: 0, falsePositive: 0, dismissed: 0 });

    if (reports.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No reports or dismissals saved on this device yet.";
      reportsList.appendChild(li);
      return;
    }

    reports.slice(0, 20).forEach((r) => {
      const li = document.createElement("li");
      const top = document.createElement("div");
      top.className = "report-item-top";

      const label = document.createElement("span");
      if (r.type === "false_positive") label.textContent = "False Positive";
      else if (r.type === "dismissed") label.textContent = "Dismissed";
      else label.textContent = "Scam Report";

      const target = document.createElement("span");
      target.textContent = r.domain || r.url || "Unknown";

      top.appendChild(label);
      top.appendChild(target);
      li.appendChild(top);

      if (r.timestamp) {
        const meta = document.createElement("div");
        meta.className = "report-item-meta";
        meta.textContent = formatTimestamp(r.timestamp);
        li.appendChild(meta);
      }

      if (r.note) {
        const note = document.createElement("div");
        note.className = "report-item-note";
        note.textContent = r.note;
        li.appendChild(note);
      }
      reportsList.appendChild(li);
    });
  }

  async function updateSetting(patch) {
    const resp = await sendMessage({ type: "UPDATE_SETTINGS", patch });
    if (resp && resp.ok) {
      renderSettings(resp.settings);
      renderStatus(resp.status || currentStatus, resp.settings);
    }
  }

  async function init() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs[0] || null;

    const resp = await sendMessage({
      type: "GET_TAB_STATUS",
      tabId: activeTab ? activeTab.id : undefined,
      tabUrl: activeTab ? activeTab.url : undefined
    });

    if (!resp || !resp.ok) {
      statusTitle.textContent = "Unable to check this tab";
      return;
    }

    renderSettings(resp.settings);
    renderStatus(resp.status, resp.settings);
    renderBlocklistMeta(resp.blocklistInfo, resp.syncMeta);
    renderAllowlist(resp.allowlist || []);
    feedUrlInput.value = resp.remoteFeedUrl || "";
    renderReportStats(resp.reportStats || { total: resp.reportsCount || 0, scam: 0, falsePositive: 0, dismissed: 0 });

    // Pre-fill report target input safely
    if (resp.status && resp.status.details && resp.status.details.senderEmail) {
      reportTargetInput.value = resp.status.details.senderEmail;
    } else if (activeTab && activeTab.url && /^https?:\/\//i.test(activeTab.url)) {
      reportTargetInput.value = activeTab.url;
    }
  }

  // Event bindings
  toggleProtection.addEventListener("change", () => {
    updateSetting({ protectionEnabled: toggleProtection.checked });
  });

  togglePages.addEventListener("change", () => {
    updateSetting({ pageScanningEnabled: togglePages.checked });
  });

  toggleGmail.addEventListener("change", () => {
    updateSetting({ gmailScanningEnabled: toggleGmail.checked });
  });

  sensitivitySelect.addEventListener("change", () => {
    const mode = sensitivitySelect.value;
    customSensitivityBox.hidden = mode !== "custom";
    sensitivityCaption.textContent = SENSITIVITY_CAPTIONS[mode] || SENSITIVITY_CAPTIONS.balanced;
    updateSetting({ sensitivity: mode });
  });

  function updateCustomSetting() {
    updateSetting({
      sensitivity: "custom",
      customSensitivity: {
        maxEditDistance: Number(customEditDist.value),
        urgencyThreshold: customUrgencyThreshold.value,
        bannerTrigger: customBannerTrigger.value
      }
    });
  }

  customEditDist.addEventListener("change", updateCustomSetting);
  customUrgencyThreshold.addEventListener("change", updateCustomSetting);
  customBannerTrigger.addEventListener("change", updateCustomSetting);

  saveFeedUrlBtn.addEventListener("click", async () => {
    const raw = feedUrlInput.value.trim();
    feedUrlFeedback.classList.remove("feed-error", "feed-ok");
    if (raw) {
      try {
        const parsed = new URL(raw);
        if (parsed.protocol !== "https:") {
          feedUrlFeedback.textContent = "Only https:// URLs are allowed for privacy and security.";
          feedUrlFeedback.classList.add("feed-error");
          return;
        }
        if (parsed.username || parsed.password) {
          feedUrlFeedback.textContent = "Feed URL must not include a username or password.";
          feedUrlFeedback.classList.add("feed-error");
          return;
        }
      } catch {
        feedUrlFeedback.textContent = "Enter a valid https:// URL or leave blank for the local list.";
        feedUrlFeedback.classList.add("feed-error");
        return;
      }
    }

    saveFeedUrlBtn.disabled = true;
    const resp = await sendMessage({ type: "SET_BLOCKLIST_FEED_URL", url: raw });
    saveFeedUrlBtn.disabled = false;

    if (!resp || !resp.ok) {
      feedUrlFeedback.textContent = (resp && resp.error) || "Could not save feed URL.";
      feedUrlFeedback.classList.add("feed-error");
      return;
    }

    feedUrlInput.value = resp.remoteFeedUrl || "";
    if (!resp.remoteFeedUrl) {
      feedUrlFeedback.textContent = "Cleared — using bundled local blocklist.";
      feedUrlFeedback.classList.add("feed-ok");
      renderBlocklistMeta(resp.blocklistInfo, resp.syncMeta);
    } else {
      feedUrlFeedback.textContent = "HTTPS feed URL saved. Click 'Sync blocklist now' to update.";
      feedUrlFeedback.classList.add("feed-ok");
    }
  });

  toggleAllowlistBtn.addEventListener("click", () => {
    const willOpen = allowlistPanel.hidden;
    allowlistPanel.hidden = !willOpen;
    toggleAllowlistBtn.textContent = willOpen ? "Hide" : "Manage";
  });

  addAllowlistBtn.addEventListener("click", async () => {
    const domain = allowlistInput.value.trim();
    allowlistFeedback.classList.remove("feed-error", "feed-ok");
    if (!domain) {
      allowlistFeedback.textContent = "Enter a domain like example.com.";
      allowlistFeedback.classList.add("feed-error");
      return;
    }
    const resp = await sendMessage({ type: "ADD_ALLOWLIST_DOMAIN", domain });
    if (!resp || !resp.ok) {
      allowlistFeedback.textContent = (resp && resp.error) || "Invalid domain name.";
      allowlistFeedback.classList.add("feed-error");
      return;
    }
    allowlistInput.value = "";
    allowlistFeedback.textContent = `Added ${resp.domain} to local trusted domains.`;
    allowlistFeedback.classList.add("feed-ok");
    renderAllowlist(resp.allowlist);
    if (resp.status) renderStatus(resp.status, currentSettings);
  });

  toggleFamilyAlert.addEventListener("change", () => {
    const enabled = toggleFamilyAlert.checked;
    familyAlertBox.hidden = !enabled;
    updateSetting({ familyAlertEnabled: enabled });
  });

  saveFamilyBtn.addEventListener("click", async () => {
    await updateSetting({
      familyAlertEnabled: true,
      familyAlertContact: familyContactInput.value
    });
    familyNote.textContent = "Saved locally as a placeholder. No alerts or messages are sent externally.";
  });

  reportForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const selectedType = reportForm.querySelector('input[name="reportType"]:checked');
    const type = selectedType ? selectedType.value : "scam";
    const target = reportTargetInput.value.trim();

    let domain = target;
    try {
      if (/^https?:\/\//i.test(target)) {
        domain = new URL(target).hostname;
      } else if (target.includes("@")) {
        domain = target.split("@").pop() || target;
      }
    } catch {
      domain = target;
    }

    const resp = await sendMessage({
      type: "SUBMIT_REPORT",
      report: {
        type,
        url: target,
        domain,
        riskLevel: currentStatus ? currentStatus.level : "unknown",
        note: reportNoteInput.value,
        source: "popup"
      }
    });

    if (resp && resp.ok) {
      renderReportStats(resp.reportStats || { total: resp.reportsCount, scam: 0, falsePositive: 0, dismissed: 0 });
      reportNoteInput.value = "";
      reportFeedback.textContent = type === "false_positive"
        ? "Saved locally (false positive)."
        : "Saved locally (scam report).";
      if (!reportsPanel.hidden) refreshReportsList();
      setTimeout(() => {
        reportFeedback.textContent = "";
      }, 3000);
    }
  });

  toggleReportsBtn.addEventListener("click", async () => {
    const willOpen = reportsPanel.hidden;
    reportsPanel.hidden = !willOpen;
    if (willOpen) {
      await refreshReportsList();
    }
  });

  exportReportsBtn.addEventListener("click", async () => {
    const resp = await sendMessage({ type: "EXPORT_REPORTS" });
    if (!resp || !resp.ok || !resp.payload) return;
    const blob = new Blob([JSON.stringify(resp.payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `local-shield-reports-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  clearReportsBtn.addEventListener("click", async () => {
    const resp = await sendMessage({ type: "CLEAR_REPORTS" });
    if (resp && resp.ok) {
      renderReportStats(resp.reportStats);
      refreshReportsList();
    }
  });

  refreshBlocklistBtn.addEventListener("click", async () => {
    refreshBlocklistBtn.disabled = true;
    refreshBlocklistBtn.textContent = "Syncing…";
    const resp = await sendMessage({ type: "SYNC_BLOCKLIST_NOW" });
    if (resp && resp.ok) {
      renderBlocklistMeta(resp.blocklistInfo, resp.syncMeta);
      refreshBlocklistBtn.textContent = resp.syncSucceeded ? "Synced!" : "Kept local list";
      setTimeout(() => {
        refreshBlocklistBtn.textContent = "Sync blocklist now";
        refreshBlocklistBtn.disabled = false;
      }, 1800);
    } else {
      refreshBlocklistBtn.textContent = "Sync blocklist now";
      refreshBlocklistBtn.disabled = false;
    }
  });

  init();
})();
