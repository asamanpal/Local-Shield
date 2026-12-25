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

  const toggleProtection = document.getElementById("toggleProtection");
  const togglePages = document.getElementById("togglePages");
  const toggleGmail = document.getElementById("toggleGmail");
  const sensitivitySelect = document.getElementById("sensitivitySelect");
  const sensitivityCaption = document.getElementById("sensitivityCaption");
  const customSensitivityBox = document.getElementById("customSensitivityBox");
  const customEditDist = document.getElementById("customEditDist");
  const customUrgencyThreshold = document.getElementById("customUrgencyThreshold");
  const customBannerTrigger = document.getElementById("customBannerTrigger");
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
  const toggleReportsBtn = document.getElementById("toggleReportsBtn");
  const reportsPanel = document.getElementById("reportsPanel");
  const reportsList = document.getElementById("reportsList");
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
      if (status.details && status.details.officialBrand) {
        statusTitle.textContent = `Looks safe — Official ${status.details.officialBrand}`;
      } else {
        statusTitle.textContent = isEmail ? "This email looks safe" : "No warning signs found";
      }
      statusDesc.textContent = "Checked locally on your device. Zero data left your browser.";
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

    if (status.suggestedOfficialSite && status.suggestedOfficialSite.url && status.level !== "safe") {
      verifyOfficialBtn.textContent = `Verify Official ${status.suggestedOfficialSite.name}`;
      verifyOfficialBtn.onclick = () => {
        chrome.tabs.create({ url: status.suggestedOfficialSite.url });
      };
      statusActionRow.hidden = false;
    }
  }

  function renderSettings(settings) {
    if (!settings) return;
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
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    });
  }

  function renderBlocklistMeta(info, syncMeta) {
    if (info) {
      blocklistMeta.textContent = `List v${info.version} · ${info.domainsCount} domains · ${info.brandsCount} brands`;
    }

    syncStatusPill.classList.remove("sync-up-to-date", "sync-fallback", "sync-error");
    const status = (syncMeta && syncMeta.status) || "fallback";
    if (status === "up-to-date") {
      syncStatusPill.classList.add("sync-up-to-date");
      syncStatusPill.textContent = "Up-to-date";
      const when = formatTimestamp(syncMeta.lastFetchedAt);
      syncTimestamp.textContent = when ? `Last synced ${when}` : "Synced from remote feed";
    } else if (status === "error") {
      syncStatusPill.classList.add("sync-error");
      syncStatusPill.textContent = "Error";
      syncTimestamp.textContent = (syncMeta && syncMeta.error) || "Sync failed — using local list";
    } else {
      syncStatusPill.classList.add("sync-fallback");
      syncStatusPill.textContent = "Local fallback";
      const when = syncMeta && syncMeta.lastFetchedAt ? formatTimestamp(syncMeta.lastFetchedAt) : "";
      syncTimestamp.textContent = when
        ? `Last synced ${when} (using local backup)`
        : "Using bundled local blocklist";
    }
  }

  async function refreshReportsList() {
    const resp = await sendMessage({ type: "GET_REPORTS" });
    reportsList.textContent = "";
    const reports = resp && Array.isArray(resp.reports) ? resp.reports : [];
    reportsCount.textContent = String(reports.length);

    if (reports.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No reports saved on this device yet.";
      reportsList.appendChild(li);
      return;
    }

    reports.slice(0, 20).forEach((r) => {
      const li = document.createElement("li");
      const top = document.createElement("div");
      top.className = "report-item-top";

      const label = document.createElement("span");
      label.textContent = r.type === "false_positive" ? "False Positive" : "Scam Report";
      const target = document.createElement("span");
      target.textContent = r.domain || r.url || "Unknown";

      top.appendChild(label);
      top.appendChild(target);
      li.appendChild(top);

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
    reportsCount.textContent = String(resp.reportsCount || 0);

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
      reportsCount.textContent = String(resp.reportsCount);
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

  clearReportsBtn.addEventListener("click", async () => {
    const resp = await sendMessage({ type: "CLEAR_REPORTS" });
    if (resp && resp.ok) {
      reportsCount.textContent = "0";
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
