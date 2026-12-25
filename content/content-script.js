/**
 * Local Shield — Content Script
 * ------------------------------
 * Runs on Gmail and general HTTP/HTTPS web pages.
 * - Inspects visible sender details, links, and text locally.
 * - Stays completely quiet when a page or email looks genuine.
 * - Shows a calm, dismissible top warning banner when risk is suspicious or high.
 * - Zero external requests, zero innerHTML injection of untrusted data.
 */
/* global PhishGuardDetector */
(function () {
  "use strict";

  // Top frame only — avoid duplicate banners inside iframes
  if (window.top !== window.self) return;

  const BANNER_ID = "pg-defense-banner";
  const IS_GMAIL = window.location.hostname === "mail.google.com";

  let currentBannerKey = null;
  let originalBodyPaddingTop = null;
  let bodyPaddingAdjusted = false;
  let lastGmailSignature = "";
  let gmailObserver = null;
  let gmailScanTimer = null;

  /**
   * Safely send a message to the background service worker.
   */
  function sendMessage(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(payload, (response) => {
          if (chrome.runtime.lastError) {
            resolve(null);
            return;
          }
          resolve(response || null);
        });
      } catch {
        resolve(null);
      }
    });
  }

  /**
   * Short, deterministic string hash for per-item dismissal keys.
   */
  function simpleHash(str) {
    let h = 2166136261;
    const s = String(str || "");
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(36);
  }

  /**
   * Remove the top warning banner and restore host page spacing cleanly.
   */
  function removeBanner() {
    const existing = document.getElementById(BANNER_ID);
    if (existing) existing.remove();
    currentBannerKey = null;

    if (bodyPaddingAdjusted && document.body) {
      document.body.style.paddingTop = originalBodyPaddingTop || "";
      bodyPaddingAdjusted = false;
      originalBodyPaddingTop = null;
    }
  }

  /**
   * Push page content slightly down while banner is visible so headers aren't covered.
   */
  function applyBannerSpacing(bannerEl) {
    if (!document.body || !bannerEl) return;
    requestAnimationFrame(() => {
      const height = bannerEl.getBoundingClientRect().height;
      if (height > 0) {
        if (!bodyPaddingAdjusted) {
          originalBodyPaddingTop = document.body.style.paddingTop;
          bodyPaddingAdjusted = true;
        }
        const currentPx = parseFloat(window.getComputedStyle(document.body).paddingTop) || 0;
        const basePx = parseFloat(originalBodyPaddingTop) || 0;
        const targetPx = Math.max(currentPx, basePx) + Math.ceil(height);
        document.body.style.paddingTop = `${Math.min(targetPx, 260)}px`;
      }
    });
  }

  /**
   * Helper to create an element safely with textContent.
   */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  /**
   * Render the calm, accessible warning banner at the top of the page.
   */
  function showBanner(result, meta) {
    if (!result || result.level === "safe") {
      removeBanner();
      return;
    }

    const dismissKey = meta.dismissKey || window.location.href;
    if (currentBannerKey === dismissKey && document.getElementById(BANNER_ID)) {
      return;
    }

    removeBanner();
    currentBannerKey = dismissKey;

    const isHigh = result.level === "high";
    const isEmail = meta.mode === "email";

    const root = document.createElement("div");
    root.id = BANNER_ID;
    root.setAttribute("role", "alert");
    root.setAttribute("aria-live", "polite");

    const card = el("div", `pg-banner-card ${isHigh ? "pg-level-high" : "pg-level-suspicious"}`);
    const inner = el("div", "pg-banner-inner");

    // Left: icon + plain-language explanation
    const main = el("div", "pg-banner-main");
    const icon = el("div", "pg-banner-icon", isHigh ? "!" : "?");
    icon.setAttribute("aria-hidden", "true");

    const copy = el("div", "pg-banner-copy");
    const titleRow = el("div", "pg-banner-title-row");

    const headingText = isHigh
      ? (isEmail ? "Heads up: This email looks like a possible scam" : "Heads up: This website looks risky")
      : (isEmail ? "Please double-check this email before clicking" : "Please double-check this website");

    titleRow.appendChild(el("h2", "pg-banner-title", headingText));
    titleRow.appendChild(el("span", "pg-banner-pill", isHigh ? "High Risk" : "Suspicious"));
    titleRow.appendChild(el("span", "pg-banner-pill", "Checked locally on your device"));
    copy.appendChild(titleRow);

    const reasons = Array.isArray(result.reasons) && result.reasons.length > 0
      ? result.reasons
      : ["Several details in this message or address look unusual."];

    const list = el("ul", "pg-banner-reasons");
    reasons.slice(0, 3).forEach((reason) => {
      list.appendChild(el("li", "", reason));
    });
    copy.appendChild(list);

    const reassurance = isEmail
      ? "Avoid clicking links, sharing passwords/OTPs, or making payments until you verify this sender directly."
      : "No personal data was uploaded. You can ignore this warning if you trust this site.";
    copy.appendChild(el("p", "pg-banner-note", reassurance));

    main.appendChild(icon);
    main.appendChild(copy);

    // Inline drawer for either official site tip or local Report Scam / False Positive form
    const drawer = el("div", "pg-banner-drawer");
    drawer.hidden = true;

    function openTipDrawer(messageText) {
      drawer.textContent = "";
      drawer.hidden = false;
      const tip = el("span", "", messageText);
      const closeBtn = el("button", "pg-btn pg-btn-ghost", "Close");
      closeBtn.type = "button";
      closeBtn.addEventListener("click", () => {
        drawer.hidden = true;
      });
      drawer.appendChild(tip);
      drawer.appendChild(closeBtn);
    }

    function openReportDrawer() {
      drawer.textContent = "";
      drawer.hidden = false;

      const radioGroup = el("div", "pg-radio-group");

      const scamLabel = el("label", "pg-radio-label");
      const scamInput = document.createElement("input");
      scamInput.type = "radio";
      scamInput.name = "pg-report-type";
      scamInput.value = "scam";
      scamInput.checked = true;
      scamLabel.appendChild(scamInput);
      scamLabel.appendChild(document.createTextNode("Report as scam"));

      const fpLabel = el("label", "pg-radio-label");
      const fpInput = document.createElement("input");
      fpInput.type = "radio";
      fpInput.name = "pg-report-type";
      fpInput.value = "false_positive";
      fpLabel.appendChild(fpInput);
      fpLabel.appendChild(document.createTextNode("Looks safe (false positive)"));

      radioGroup.appendChild(scamLabel);
      radioGroup.appendChild(fpLabel);

      const noteInput = el("input", "pg-input");
      noteInput.type = "text";
      noteInput.placeholder = "Optional note (saved only on this device)...";
      noteInput.maxLength = 240;

      const submitBtn = el("button", "pg-btn pg-btn-primary", "Save Locally");
      submitBtn.type = "button";

      const cancelBtn = el("button", "pg-btn pg-btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => {
        drawer.hidden = true;
      });

      const statusMsg = el("span", "pg-status-msg", "");

      submitBtn.addEventListener("click", async () => {
        submitBtn.disabled = true;
        const type = fpInput.checked ? "false_positive" : "scam";
        const resp = await sendMessage({
          type: "SUBMIT_REPORT",
          report: {
            type,
            url: meta.targetUrl || window.location.href,
            domain: (result.details && (result.details.senderDomain || result.details.hostname)) || window.location.hostname,
            riskLevel: result.level,
            note: noteInput.value,
            source: isEmail ? "gmail-banner" : "page-banner"
          }
        });
        if (resp && resp.ok) {
          drawer.textContent = "";
          const doneMsg = el(
            "span",
            "pg-status-msg",
            type === "false_positive"
              ? "Saved locally as a false positive. Nothing was uploaded."
              : "Saved locally to your scam log. Nothing was uploaded."
          );
          const doneClose = el("button", "pg-btn pg-btn-ghost", "Done");
          doneClose.type = "button";
          doneClose.addEventListener("click", () => {
            drawer.hidden = true;
          });
          drawer.appendChild(doneMsg);
          drawer.appendChild(doneClose);
        } else {
          submitBtn.disabled = false;
          statusMsg.textContent = "Could not save locally. Please try again.";
        }
      });

      drawer.appendChild(radioGroup);
      drawer.appendChild(noteInput);
      drawer.appendChild(submitBtn);
      drawer.appendChild(cancelBtn);
      drawer.appendChild(statusMsg);
    }

    // Right: one-click action buttons
    const actions = el("div", "pg-banner-actions");

    const official = result.suggestedOfficialSite;
    const verifyBtn = el(
      "button",
      "pg-btn pg-btn-primary",
      official && official.name ? `Verify Official ${official.name}` : "Verify Official Site"
    );
    verifyBtn.type = "button";
    verifyBtn.addEventListener("click", () => {
      if (official && official.url) {
        window.open(official.url, "_blank", "noopener,noreferrer");
      } else {
        openTipDrawer(
          "To stay safe, open a new tab and type the company's official website yourself, or use a bookmark you saved earlier — instead of using links on this page."
        );
      }
    });

    const reportBtn = el("button", "pg-btn pg-btn-secondary", "Report Scam / False Positive");
    reportBtn.type = "button";
    reportBtn.addEventListener("click", () => {
      if (drawer.hidden) {
        openReportDrawer();
      } else {
        drawer.hidden = true;
      }
    });

    const dismissBtn = el("button", "pg-btn pg-btn-ghost", "Ignore / Dismiss");
    dismissBtn.type = "button";
    dismissBtn.addEventListener("click", async () => {
      await sendMessage({ type: "DISMISS_ALERT", dismissKey });
      removeBanner();
    });

    actions.appendChild(verifyBtn);
    actions.appendChild(reportBtn);
    actions.appendChild(dismissBtn);

    inner.appendChild(main);
    inner.appendChild(actions);
    card.appendChild(inner);
    card.appendChild(drawer);
    root.appendChild(card);

    // Allow Escape to close an open inline drawer
    root.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape" && !drawer.hidden) {
        drawer.hidden = true;
      }
    });

    document.documentElement.appendChild(root);
    applyBannerSpacing(root);
  }

  /**
   * Collect visible anchor links inside a container element.
   */
  function extractLinks(container, ignoreHost) {
    const anchors = container.querySelectorAll("a[href]");
    const links = [];
    const seen = new Set();

    for (let i = 0; i < anchors.length && links.length < 60; i++) {
      const a = anchors[i];
      const href = a.getAttribute("href");
      if (!href || href.startsWith("#") || href.startsWith("mailto:") || href.startsWith("tel:") || href.startsWith("javascript:")) {
        continue;
      }

      let absoluteHref = href;
      try {
        absoluteHref = new URL(href, window.location.href).href;
      } catch {
        continue;
      }

      // Skip links pointing back into Gmail UI itself
      if (ignoreHost) {
        try {
          const parsedHost = new URL(absoluteHref).hostname.toLowerCase();
          if (parsedHost === ignoreHost || (parsedHost === "accounts.google.com" && IS_GMAIL)) {
            continue;
          }
        } catch {
          continue;
        }
      }

      const text = (a.innerText || a.textContent || "").trim().replace(/\s+/g, " ").slice(0, 120);
      const dedupeKey = `${text}|${absoluteHref}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      links.push({ text, href: absoluteHref });
    }

    return links;
  }

  /**
   * Extract visible text safely capped to keep checks snappy.
   */
  function extractVisibleText(container, maxLen) {
    if (!container) return "";
    const raw = container.innerText || container.textContent || "";
    return raw.replace(/\s+/g, " ").trim().slice(0, maxLen || 6000);
  }

  function shouldDisplayBanner(result) {
    if (!result || result.level === "safe") return false;
    if (result.details && typeof result.details.shouldShowBanner === "boolean") {
      return result.details.shouldShowBanner;
    }
    return result.level === "suspicious" || result.level === "high";
  }

  /**
   * Inspect a standard web page (non-Gmail).
   */
  async function scanWebPage() {
    if (!document.body) return;
    const url = window.location.href;
    const dismissKey = `page:${url}`;

    const links = extractLinks(document.body, "");
    const text = extractVisibleText(document.body, 5000);
    const hasPasswordField = Boolean(document.querySelector('input[type="password"]'));

    const response = await sendMessage({
      type: "ANALYZE_CONTEXT",
      dismissKey,
      context: {
        mode: "page",
        url,
        title: document.title || "",
        text,
        links,
        hasPasswordField
      }
    });

    if (!response || !response.ok || response.disabled) {
      removeBanner();
      return;
    }

    if (response.dismissed) {
      removeBanner();
      return;
    }

    if (shouldDisplayBanner(response.result)) {
      showBanner(response.result, {
        mode: "page",
        dismissKey,
        targetUrl: url
      });
    } else {
      removeBanner();
    }
  }

  /**
   * Find the currently opened Gmail email message container and sender metadata.
   */
  function extractGmailMessage() {
    // Opened email message bodies in Gmail use .a3s (usually .a3s.aiL for loaded content)
    const bodies = Array.from(document.querySelectorAll(".a3s.aiL, .a3s")).filter((elNode) => {
      // Ignore hidden collapsed elements
      const rect = elNode.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    });

    if (bodies.length === 0) return null;

    // Inspect the latest visible message in the opened thread
    const bodyEl = bodies[bodies.length - 1];
    const messageCard = bodyEl.closest(".adn, .gs, [data-message-id]") || document;

    // Sender display name and email address
    const senderNode = messageCard.querySelector(".gD[email]") || document.querySelector(".gD[email]");
    const senderEmail = senderNode ? (senderNode.getAttribute("email") || "").trim() : "";
    const senderName = senderNode ? (senderNode.getAttribute("name") || senderNode.textContent || "").trim() : "";

    // Subject line
    const subjectNode = document.querySelector("h2.hP");
    const subject = subjectNode ? (subjectNode.textContent || "").trim() : "";

    // Check if an expanded details table mentions "reply-to:"
    let replyTo = "";
    const headerRows = messageCard.querySelectorAll(".ajv");
    for (const row of headerRows) {
      const rowText = (row.textContent || "").toLowerCase();
      if (rowText.includes("reply-to:")) {
        const emailMatch = row.textContent.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
        if (emailMatch) replyTo = emailMatch[0];
        break;
      }
    }

    const bodyText = extractVisibleText(bodyEl, 8000);
    const links = extractLinks(bodyEl, "mail.google.com");

    return {
      sender: { name: senderName, email: senderEmail, replyTo },
      subject,
      bodyText,
      links
    };
  }

  /**
   * Inspect the currently open Gmail email, staying quiet if genuine or if back in inbox.
   */
  async function scanGmailView() {
    const email = extractGmailMessage();
    if (!email) {
      if (lastGmailSignature) {
        lastGmailSignature = "";
        removeBanner();
        sendMessage({ type: "RESET_EMAIL_STATE" });
      }
      return;
    }

    const signature = simpleHash(
      `${email.sender.email}|${email.sender.name}|${email.subject}|${email.bodyText.slice(0, 200)}|${email.links.length}`
    );
    if (signature === lastGmailSignature) return;
    lastGmailSignature = signature;

    const dismissKey = `gmail:${signature}`;
    const response = await sendMessage({
      type: "ANALYZE_CONTEXT",
      dismissKey,
      context: {
        mode: "email",
        url: window.location.href,
        title: email.subject,
        text: email.bodyText,
        links: email.links,
        sender: email.sender
      }
    });

    if (!response || !response.ok || response.disabled || response.dismissed) {
      removeBanner();
      return;
    }

    if (shouldDisplayBanner(response.result)) {
      showBanner(response.result, {
        mode: "email",
        dismissKey,
        targetUrl: window.location.href
      });
    } else {
      removeBanner();
    }
  }

  function scheduleGmailScan() {
    if (gmailScanTimer) clearTimeout(gmailScanTimer);
    gmailScanTimer = setTimeout(() => {
      scanGmailView();
    }, 350);
  }

  /**
   * Initialize content script cleanly based on site type.
   */
  function init() {
    if (IS_GMAIL) {
      scheduleGmailScan();
      window.addEventListener("hashchange", scheduleGmailScan);
      if (document.body) {
        gmailObserver = new MutationObserver(scheduleGmailScan);
        gmailObserver.observe(document.body, { childList: true, subtree: true });
      }
    } else {
      scanWebPage();
    }

    // React immediately when user updates settings, custom sensitivity, or synced blocklist
    if (chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== "local") return;
        const settingsChanged = Boolean(changes.pg_settings);
        const blocklistChanged = Boolean(changes.pg_blocklist);
        if (!settingsChanged && !blocklistChanged) return;

        if (settingsChanged) {
          const next = changes.pg_settings.newValue;
          if (!next || !next.protectionEnabled) {
            removeBanner();
            return;
          }
          if (IS_GMAIL && !next.gmailScanningEnabled) {
            removeBanner();
            return;
          }
          if (!IS_GMAIL && !next.pageScanningEnabled) {
            removeBanner();
            return;
          }
        }

        // Force re-evaluation so new thresholds / banner trigger / blocklist apply right away
        currentBannerKey = null;
        if (IS_GMAIL) {
          lastGmailSignature = "";
          scheduleGmailScan();
        } else {
          scanWebPage();
        }
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
