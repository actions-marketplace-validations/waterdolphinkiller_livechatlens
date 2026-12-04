(function initSidePanel() {
  const {
    analyzeConversation,
    formatSanitizedReceiptMarkdown,
    buildChargebackNarrative,
    buildDisputeEvidencePdf,
    buildRegulatoryComplaintPacket,
    buildSealedEvidenceZip,
    buildRfc3161Request,
    inspectRfc3161Token,
    sha256BytesHex,
    promiseLockKey,
    verifyPromiseLockChain,
    buildSessionDigest,
    buildSupportWrapped,
    renderSupportWrappedSvg,
    buildMerchantMemory,
    buildFollowUpDeadlines,
    buildTransparencyIndexEntry,
    buildCopilotReport,
  } = window.LiveChatLensCore;

  const STORAGE_DIGESTS_KEY = "lcl_digests_v1";
  const STORAGE_PREFS_KEY = "lcl_copilot_prefs_v1";

  let lastResult = null;
  let lastSession = null;
  let lastCopilot = null;
  let blockedOrigins = [];
  let selectedIssuer = "chase";
  let tsaAnchor = null;
  let activePolicySnapshot = null;
  let savedDigests = [];
  const promiseFirstSeen = {};

  let userPrefs = {
    hourlyRateUsd: 35,
    mandate: {
      noStoreCredit: true,
      refundToOriginalPayment: true,
      noFees: true,
      noNewSubscription: false,
    },
  };

  const el = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function flashButton(btn, label) {
    if (!btn) return;
    const orig = btn.textContent;
    btn.textContent = label;
    setTimeout(() => {
      btn.textContent = orig;
    }, 1400);
  }

  function loadLocalStorage() {
    if (!chrome?.storage?.local) return;
    chrome.storage.local.get([STORAGE_DIGESTS_KEY, STORAGE_PREFS_KEY], (data) => {
      if (Array.isArray(data?.[STORAGE_DIGESTS_KEY])) {
        savedDigests = data[STORAGE_DIGESTS_KEY];
      }
      if (data?.[STORAGE_PREFS_KEY] && typeof data[STORAGE_PREFS_KEY] === "object") {
        userPrefs = {
          hourlyRateUsd: Number(data[STORAGE_PREFS_KEY].hourlyRateUsd) || 35,
          mandate: {
            ...userPrefs.mandate,
            ...(data[STORAGE_PREFS_KEY].mandate || {}),
          },
        };
      }
      syncPrefsToInputs();
      renderWrappedSummary();
      if (lastSession && lastResult) renderCopilot(lastSession, lastResult);
    });
  }

  function persistPrefs() {
    if (!chrome?.storage?.local) return;
    chrome.storage.local.set({ [STORAGE_PREFS_KEY]: userPrefs });
  }

  function syncPrefsToInputs() {
    el("redNoStoreCredit").checked = Boolean(userPrefs.mandate.noStoreCredit);
    el("redOrigPayment").checked = Boolean(userPrefs.mandate.refundToOriginalPayment);
    el("redNoFees").checked = Boolean(userPrefs.mandate.noFees);
    el("redNoNewSub").checked = Boolean(userPrefs.mandate.noNewSubscription);
    el("hourlyRateInput").value = String(userPrefs.hourlyRateUsd || 35);
  }

  function renderNarrativeBox(result) {
    if (!result) return;
    const nar = buildChargebackNarrative(result, { issuer: selectedIssuer });
    el("narrativeChars").textContent = `${nar.charCount}/${nar.maxChars}`;
    el("narrativePreview").textContent = nar.narrative;
  }

  function renderWrappedSummary() {
    const year = new Date().getFullYear();
    const wrapped = buildSupportWrapped(savedDigests, year, userPrefs.hourlyRateUsd);
    el("wrappedSummary").textContent =
      wrapped.sessions === 0
        ? `No local ${year} digests saved yet.`
        : `${wrapped.headline} Recovered: $${wrapped.recoveredUsd.toFixed(0)}. Badges: ${wrapped.badges.join(", ")}.`;
  }

  function renderCopilot(session, result) {
    // Pin first-observed timestamps for promises during live session
    for (const cm of result.commitments || []) {
      const k = promiseLockKey(cm);
      if (!promiseFirstSeen[k]) promiseFirstSeen[k] = Date.now();
    }

    const copilot = buildCopilotReport(session, result, {
      now: Date.now(),
      hourlyRateUsd: userPrefs.hourlyRateUsd,
      mandate: userPrefs.mandate,
      policySnapshot: activePolicySnapshot || undefined,
      firstSeenAt: promiseFirstSeen,
    });
    lastCopilot = copilot;

    // Top live telemetry badges (Runaround Score + Time Cost)
    const rBadge = el("runaroundBadge");
    rBadge.textContent = `Runaround: ${copilot.runaround.score}/100 (${copilot.runaround.grade})`;
    rBadge.className =
      copilot.runaround.score >= 70
        ? "badge badge-crit"
        : copilot.runaround.score >= 40
        ? "badge badge-warn"
        : "badge badge-ok";
    el("timeCostBadge").textContent = `Time cost: $${copilot.timeCost.costUsd.toFixed(2)} (${copilot.timeCost.minutes}m @ $${copilot.timeCost.hourlyRateUsd}/h)`;

    // B2: Merchant Memory banner
    const memBox = el("merchantMemoryBox");
    const mem = buildMerchantMemory(savedDigests, session.pageUrl || "");
    if (mem.previousSessions > 0) {
      memBox.classList.remove("hidden");
      memBox.innerHTML = `<strong>Merchant Memory &middot; ${escapeHtml(mem.merchant)}</strong><div class="muted" style="color:#bae6fd; margin-top:2px;">${escapeHtml(mem.summary)}</div>`;
    } else {
      memBox.classList.add("hidden");
    }

    // A1: Exit Guard
    const eg = copilot.exitGuard;
    const egBadge = el("exitUrgencyBadge");
    egBadge.textContent = eg.closingDetected
      ? `CLOSING · ${eg.urgency.toUpperCase()}`
      : `${eg.metCount}/${eg.applicableCount} READY`;
    egBadge.className =
      eg.urgency === "critical"
        ? "badge badge-crit"
        : eg.urgency === "warn"
        ? "badge badge-warn"
        : eg.urgency === "ok"
        ? "badge badge-ok"
        : "badge";
    el("exitSummary").textContent = eg.summary;
    const applicableItems = eg.items.filter((i) => i.status !== "not_applicable");
    if (applicableItems.length === 0) {
      el("exitItemsContainer").innerHTML = "";
    } else {
      el("exitItemsContainer").innerHTML = applicableItems
        .map((item) => {
          const icon = item.status === "met" ? "&#10003;" : "&#10007;";
          const color = item.status === "met" ? "#6ee7b7" : "#fda4af";
          const copyBtn =
            item.status === "missing"
              ? `<button class="btn copy-prompt-btn" data-text="${escapeHtml(item.promptEn)}" type="button">Copy Ask</button>`
              : `<span class="muted">Captured</span>`;
          return `<div class="check-row">
            <div><span style="color:${color}; font-weight:700;">${icon}</span> <strong>${escapeHtml(item.label)}</strong><div class="muted">${escapeHtml(item.why)}</div></div>
            ${copyBtn}
          </div>`;
        })
        .join("");
    }

    // C2: Agent Prompt Injection Guard
    const injBox = el("injectionContainer");
    if (!copilot.agentInjection.detected) {
      injBox.innerHTML = "";
    } else {
      injBox.innerHTML = copilot.agentInjection.findings
        .map(
          (f) => `<div class="alert-box">
            <div><strong>Agent Injection &middot; ${escapeHtml(f.code)}${f.hidden ? " (HIDDEN DOM)" : ""}</strong></div>
            <div class="muted" style="color:#fecdd3;">${escapeHtml(f.explanation)}</div>
            <div class="mono muted" style="margin-top:3px;">&ldquo;${escapeHtml(f.excerptRedacted)}&rdquo;</div>
          </div>`
        )
        .join("");
    }

    // C1: Consumer Mandate Guard
    const mBadge = el("mandateBadge");
    if (!copilot.mandate.active) {
      mBadge.textContent = "Off";
      mBadge.className = "badge";
    } else if (copilot.mandate.acceptedCount > 0) {
      mBadge.textContent = `CROSSED (${copilot.mandate.acceptedCount})`;
      mBadge.className = "badge badge-crit";
    } else if (copilot.mandate.violations.length > 0) {
      mBadge.textContent = `OFFERED (${copilot.mandate.violations.length})`;
      mBadge.className = "badge badge-warn";
    } else {
      mBadge.textContent = "Intact";
      mBadge.className = "badge badge-ok";
    }
    const mBox = el("mandateContainer");
    if (copilot.mandate.violations.length === 0) {
      mBox.innerHTML = `<div class="muted">${escapeHtml(copilot.mandate.summary)}</div>`;
    } else {
      mBox.innerHTML = copilot.mandate.violations
        .map(
          (v) => `<div class="${v.status === "accepted" ? "alert-box" : "risk-box"}">
            <div><strong>${v.status === "accepted" ? "RED LINE ACCEPTED" : "Forbidden Offer"} &middot; ${escapeHtml(v.rule)}</strong></div>
            <div class="muted">${escapeHtml(v.explanation)}</div>
          </div>`
        )
        .join("");
    }

    // A2: Promise Locks
    const lockBox = el("promiseLockContainer");
    const chain = copilot.promiseLocks;
    if (chain.locks.length === 0) {
      lockBox.innerHTML = `<div class="muted">No commitments locked yet.</div>`;
    } else {
      const check = verifyPromiseLockChain(chain);
      const header = `<div class="row" style="margin-bottom:4px;">
        <strong>&#128274; ${chain.locks.length} Promise(s) Locked</strong>
        <span class="badge ${check.intact ? "badge-ok" : "badge-crit"}">${check.intact ? "Chain Intact" : "Tampered"}</span>
      </div>`;
      lockBox.innerHTML =
        header +
        chain.locks
          .map(
            (l) => `<div class="risk-box">
              <div><strong>#${l.seq} ${escapeHtml(l.category)}</strong> [${escapeHtml(l.qualifier)}]</div>
              <div style="margin:2px 0;">&ldquo;${escapeHtml(l.excerptRedacted)}&rdquo;</div>
              <div class="mono muted">SHA-256: ${l.lockSha256.slice(0, 16)}&hellip;</div>
            </div>`
          )
          .join("");
    }

    // A3: Escape Route Map
    const er = copilot.escapeRoute;
    const erBox = el("escapeRouteContainer");
    if (er.status === "not_needed") {
      erBox.innerHTML = `<div class="muted">Escape Route: idle (${escapeHtml(er.hintSource)}).</div>`;
    } else if (er.status === "escalated") {
      erBox.innerHTML = `<div class="prompt-box"><strong>Human Escalation Reached</strong> (${er.requestCount} request(s)).</div>`;
    } else {
      const mins = Math.round((er.elapsedSinceFirstRequestMs / 60000) * 10) / 10;
      erBox.innerHTML = `<div class="prompt-box">
        <div class="row">
          <strong>Next Escape Phrase (${escapeHtml(er.platformId)} &middot; ${er.requestCount} req &middot; ${mins}m)</strong>
          <button class="btn copy-prompt-btn" data-text="${escapeHtml(er.nextPhrase)}" type="button">Copy Phrase</button>
        </div>
        <div style="margin-top:4px;">&ldquo;${escapeHtml(er.nextPhrase)}&rdquo;</div>
        <div class="muted" style="margin-top:4px;">Tip: ${escapeHtml(er.fallbacks[0] || "")}</div>
      </div>`;
    }

    // A4: Policy Diff
    const pBadge = el("policyBadge");
    const pBox = el("policyContainer");
    if (!copilot.policy) {
      pBadge.textContent = "No Snapshot";
      pBadge.className = "badge";
      pBox.innerHTML = `<div class="muted">Open the merchant&rsquo;s Returns / Refund Policy tab and click Capture to diff chat claims against official policy terms.</div>`;
    } else {
      const p = copilot.policy;
      if (p.conflicts.length > 0) {
        pBadge.textContent = `${p.conflicts.length} Conflict(s)`;
        pBadge.className = "badge badge-crit";
      } else {
        pBadge.textContent = "Captured";
        pBadge.className = "badge badge-ok";
      }
      const termBits = [];
      if (p.terms.refundWindowDays) termBits.push(`${p.terms.refundWindowDays}d window`);
      if (p.terms.refundMethod !== "unknown") termBits.push(`method: ${p.terms.refundMethod}`);
      if (p.terms.noRestockingFee) termBits.push("no restocking fee");
      if (p.terms.freeReturnShipping) termBits.push("free return shipping");
      if (p.terms.cancelAnytime) termBits.push("cancel anytime");

      const conflictsHtml = p.conflicts
        .map(
          (c) => `<div class="alert-box">
            <div><strong>Conflict &middot; ${escapeHtml(c.code)}</strong></div>
            <div class="muted" style="color:#fecdd3;">${escapeHtml(c.explanation)}</div>
            <div class="muted" style="margin-top:3px;">Policy: &ldquo;${escapeHtml(c.policyClause)}&rdquo;</div>
          </div>`
        )
        .join("");

      pBox.innerHTML = `<div class="muted">URL: ${escapeHtml(p.snapshotUrlRedacted)}</div>
        <div class="mono muted">Policy SHA-256: ${p.snapshotSha256.slice(0, 20)}&hellip;</div>
        <div class="muted" style="margin-top:4px;">Terms: ${escapeHtml(termBits.join(" · ") || "none extracted")}</div>
        ${!p.sameSite ? `<div class="risk-box"><strong>Domain mismatch:</strong> policy host differs from chat host.</div>` : ""}
        ${conflictsHtml}`;
    }

    // D2: Bot Bingo 5x5
    el("bingoStats").textContent = `${copilot.bingo.markedCount}/25 · ${copilot.bingo.lines} line(s)${copilot.bingo.bingo ? " · BINGO!" : ""}`;
    el("bingoGrid").innerHTML = copilot.bingo.cells
      .map((c) => `<div class="bingo-cell${c.marked ? " hit" : ""}">${escapeHtml(c.label)}</div>`)
      .join("");

    // B1: Follow-Up Deadlines
    const deadlines = buildFollowUpDeadlines(session, result);
    if (deadlines.length === 0) {
      el("deadlinesContainer").innerHTML = `<div class="muted">No follow-up deadlines triggered for this session.</div>`;
    } else {
      el("deadlinesContainer").innerHTML = deadlines
        .map((d) => {
          const dt = new Date(d.dueAt).toISOString().slice(0, 10);
          return `<div class="check-row">
            <div><strong>${escapeHtml(d.title)}</strong><div class="muted">${escapeHtml(d.basis)}</div></div>
            <span class="mono badge">${dt}</span>
          </div>`;
        })
        .join("");
    }
  }

  function renderResult(result) {
    lastResult = result;
    el("verdictBadge").textContent = `${result.label} (${result.evidenceLevel})`;
    el("coverageBadge").textContent = `coverage: ${result.coverage.status}${
      result.coverage.shadowDomDetected ? " · Shadow DOM" : ""
    } · ${result.coverage.readableTurns} turns`;
    el("summaryText").textContent = result.summary;
    const mrText = result.transparencyAudit.machineReadableMarkers?.length
      ? ` · Machine-readable: ${result.transparencyAudit.machineReadableMarkers.join(", ")}`
      : "";
    el("transparencyLine").textContent = `Transparency Audit: ${result.transparencyAudit.status}${mrText}`;
    el("hashText").textContent = result.receipt.sha256;

    if (result.receipt.combinedSha256) {
      el("combinedHashRow").classList.remove("hidden");
      el("combinedHashText").textContent = result.receipt.combinedSha256;
    } else {
      el("combinedHashRow").classList.add("hidden");
    }

    renderNarrativeBox(result);

    blockedOrigins = result.coverage.blockedIframeOrigins || [];
    if (blockedOrigins.length > 0) {
      el("iframeUnlockBox").classList.remove("hidden");
    } else {
      el("iframeUnlockBox").classList.add("hidden");
    }

    const dpBox = el("darkPatternContainer");
    if (!result.darkPatterns || !result.darkPatterns.length) {
      dpBox.innerHTML = "";
    } else {
      dpBox.innerHTML = result.darkPatterns
        .map(
          (dp) => `
          <div class="alert-box">
            <div><strong>Dark Pattern &middot; ${escapeHtml(dp.code)}</strong></div>
            <div class="muted" style="color:#fecdd3; margin-top:2px;">${escapeHtml(dp.explanation)}</div>
          </div>`
        )
        .join("");
    }

    const evBox = el("evidenceContainer");
    if (!result.evidence.length) {
      evBox.innerHTML = `<div class="muted">No direct or strong observable evidence recorded.</div>`;
    } else {
      evBox.innerHTML = result.evidence
        .map(
          (ev) => `
          <div style="padding: 7px 0; border-bottom: 1px solid rgba(148,163,184,0.12);">
            <div><strong>[${escapeHtml(ev.strength.toUpperCase())}] ${escapeHtml(ev.code)}</strong></div>
            <div>${escapeHtml(ev.explanation)}</div>
            ${ev.excerptRedacted ? `<div class="muted">Redacted excerpt: ${escapeHtml(ev.excerptRedacted)}</div>` : ""}
          </div>`
        )
        .join("");
    }

    const cmBox = el("commitmentContainer");
    if (!result.commitments.length) {
      cmBox.innerHTML = `<div class="muted">No refund, pricing, or auto-renewal commitments flagged.</div>`;
    } else {
      cmBox.innerHTML = result.commitments
        .map(
          (cm) => `
          <div class="risk-box">
            <div><strong>${escapeHtml(cm.category)}</strong> [${escapeHtml(cm.qualifier)}] &middot; ${escapeHtml(cm.speakerStateAtTurn)}</div>
            <div style="margin: 4px 0;">&ldquo;${escapeHtml(cm.excerptRedacted)}&rdquo;</div>
            <div class="muted">${escapeHtml(cm.riskNote)}</div>
          </div>`
        )
        .join("");
    }

    const defBox = el("defenseContainer");
    if (!result.defensePrompts || !result.defensePrompts.length) {
      defBox.innerHTML = "";
    } else {
      defBox.innerHTML = result.defensePrompts
        .map(
          (p) => `
          <div class="prompt-box">
            <div class="row">
              <strong>${escapeHtml(p.title)}</strong>
              <button class="btn copy-prompt-btn" data-text="${escapeHtml(p.en)}" type="button">Copy Prompt</button>
            </div>
            <div class="muted" style="margin-top: 4px;">${escapeHtml(p.en)}</div>
          </div>`
        )
        .join("");
    }

    if (lastSession) {
      renderCopilot(lastSession, result);
    }
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  // Mandate & hourly rate preference listeners
  function handlePrefsChange() {
    userPrefs = {
      hourlyRateUsd: Math.max(5, Number(el("hourlyRateInput").value) || 35),
      mandate: {
        noStoreCredit: el("redNoStoreCredit").checked,
        refundToOriginalPayment: el("redOrigPayment").checked,
        noFees: el("redNoFees").checked,
        noNewSubscription: el("redNoNewSub").checked,
      },
    };
    persistPrefs();
    renderWrappedSummary();
    if (lastSession && lastResult) renderCopilot(lastSession, lastResult);
  }

  ["redNoStoreCredit", "redOrigPayment", "redNoFees", "redNoNewSub", "hourlyRateInput"].forEach(
    (id) => el(id).addEventListener("change", handlePrefsChange)
  );

  // Global delegated handler for all Copy Prompt / Copy Ask / Copy Phrase buttons (read-only clipboard)
  document.body.addEventListener("click", (e) => {
    const btn = e.target.closest(".copy-prompt-btn");
    if (!btn) return;
    const text = btn.getAttribute("data-text") || "";
    navigator.clipboard?.writeText(text).catch(() => {});
    flashButton(btn, "Copied!");
  });

  el("capturePolicyBtn").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "LCL_CAPTURE_POLICY_SNAPSHOT" }, (res) => {
      if (!res?.ok || !res.snapshot) {
        el("policyContainer").textContent =
          res?.error || "Could not capture active tab. Open a merchant refund/returns policy page first.";
        return;
      }
      activePolicySnapshot = res.snapshot;
      flashButton(el("capturePolicyBtn"), "Captured!");
      if (lastSession && lastResult) {
        renderCopilot(lastSession, lastResult);
      } else {
        el("policyBadge").textContent = "Captured";
        el("policyBadge").className = "badge badge-ok";
        el("policyContainer").textContent = `Policy captured from ${res.snapshot.url}. Now switch back to your live-chat tab and inspect to see conflicts.`;
      }
    });
  });

  el("clearPolicyBtn").addEventListener("click", () => {
    activePolicySnapshot = null;
    if (lastSession && lastResult) {
      renderCopilot(lastSession, lastResult);
    } else {
      el("policyBadge").textContent = "No Snapshot";
      el("policyBadge").className = "badge";
      el("policyContainer").textContent = "Policy snapshot cleared.";
    }
  });

  el("saveDigestBtn").addEventListener("click", () => {
    if (!lastSession || !lastResult) return;
    const digest = buildSessionDigest(lastSession, lastResult, {
      outcome: el("outcomeSelect").value,
      recoveredUsd: Number(el("recoveredInput").value) || 0,
    });
    const idx = savedDigests.findIndex((d) => d.sessionId === digest.sessionId);
    if (idx >= 0) savedDigests[idx] = digest;
    else savedDigests.push(digest);
    if (chrome?.storage?.local) {
      chrome.storage.local.set({ [STORAGE_DIGESTS_KEY]: savedDigests });
    }
    renderWrappedSummary();
    flashButton(el("saveDigestBtn"), "Saved!");
  });

  el("downloadWrappedBtn").addEventListener("click", () => {
    const year = new Date().getFullYear();
    const list = [...savedDigests];
    if (lastSession && lastResult && !list.some((d) => d.sessionId === lastResult.receipt.sessionId)) {
      list.push(
        buildSessionDigest(lastSession, lastResult, {
          outcome: el("outcomeSelect").value,
          recoveredUsd: Number(el("recoveredInput").value) || 0,
        })
      );
    }
    const wrapped = buildSupportWrapped(list, year, userPrefs.hourlyRateUsd);
    const svg = renderSupportWrappedSvg(wrapped);
    downloadFile(`livechatlens-wrapped-${year}.svg`, svg, "image/svg+xml;charset=utf-8");
  });

  el("copyIndexEntryBtn").addEventListener("click", () => {
    if (!lastSession || !lastResult) return;
    const entry = buildTransparencyIndexEntry(lastSession, lastResult);
    navigator.clipboard?.writeText(JSON.stringify(entry, null, 2)).catch(() => {});
    flashButton(el("copyIndexEntryBtn"), "Copied JSON!");
  });

  el("issuerSelect").addEventListener("change", (ev) => {
    selectedIssuer = ev.target.value;
    if (lastResult) renderNarrativeBox(lastResult);
  });

  el("copyNarrativeBtn").addEventListener("click", () => {
    if (!lastResult) return;
    const nar = buildChargebackNarrative(lastResult, { issuer: selectedIssuer });
    navigator.clipboard?.writeText(nar.narrative).catch(() => {});
    flashButton(el("copyNarrativeBtn"), "Copied!");
  });

  el("copyCfpbBtn").addEventListener("click", () => {
    if (!lastResult) return;
    const reg = buildRegulatoryComplaintPacket(lastResult);
    navigator.clipboard
      ?.writeText(`${reg.cfpb.whatHappened}\n\nDesired Resolution: ${reg.cfpb.desiredResolution}`)
      .catch(() => {});
    flashButton(el("copyCfpbBtn"), "Copied!");
  });

  el("copyAb1609Btn").addEventListener("click", () => {
    if (!lastResult) return;
    const reg = buildRegulatoryComplaintPacket(lastResult);
    navigator.clipboard?.writeText(reg.californiaAb1609.complaintDraft).catch(() => {});
    flashButton(el("copyAb1609Btn"), "Copied!");
  });

  el("anchorTsaBtn").addEventListener("click", () => {
    if (!lastResult) return;
    const tsaOrigin = "https://freetsa.org/*";
    const tsaUrl = "https://freetsa.org/tsr";
    chrome.permissions.request({ origins: [tsaOrigin] }, (granted) => {
      if (!granted) {
        el("tsaStatusLine").textContent = "RFC 3161 TSA Anchor: Permission declined (stays 100% offline).";
        return;
      }
      el("tsaStatusLine").textContent = "RFC 3161 TSA Anchor: Sending 32-byte SHA-256 hash only…";
      const reqBytes = buildRfc3161Request(lastResult.receipt.sha256);
      chrome.runtime.sendMessage(
        { type: "LCL_REQUEST_RFC3161", tsaUrl, reqBytes: Array.from(reqBytes) },
        (res) => {
          if (!res?.ok || !Array.isArray(res.tsrBytes)) {
            el("tsaStatusLine").textContent = `RFC 3161 TSA failed: ${res?.error || "unreachable"}`;
            return;
          }
          const tsrBytes = new Uint8Array(res.tsrBytes);
          const insp = inspectRfc3161Token(tsrBytes, lastResult.receipt.sha256);
          if (!insp.pkiStatusGranted || !insp.digestEmbedded) {
            el("tsaStatusLine").textContent = `RFC 3161 TSA invalid: ${insp.summary}`;
            return;
          }
          tsaAnchor = {
            tsaUrl: res.tsaUrl,
            tokenBytes: tsrBytes,
            timestampUtc: insp.genTimeUtc || new Date().toISOString(),
          };
          el("tsaStatusLine").textContent = `RFC 3161 Anchored: ${tsaAnchor.timestampUtc} (${tsaAnchor.tsaUrl})`;
        }
      );
    });
  });

  el("startBtn").addEventListener("click", () => {
    el("statusPill").textContent = "Inspecting";
    chrome.runtime.sendMessage({ type: "LCL_START_INSPECT" }, (res) => {
      if (!res?.ok) {
        el("statusPill").textContent = "Blocked";
        el("summaryText").textContent =
          res?.error || "Cannot inspect restricted browser pages (e.g. chrome://). Open a merchant website first.";
      }
    });
  });

  el("unlockIframeBtn").addEventListener("click", () => {
    if (!blockedOrigins.length) return;
    chrome.permissions.request({ origins: blockedOrigins }, (granted) => {
      if (granted) {
        el("iframeUnlockBox").classList.add("hidden");
        chrome.runtime.sendMessage({ type: "LCL_START_INSPECT" });
      }
    });
  });

  el("pauseBtn").addEventListener("click", () => {
    el("statusPill").textContent = "Paused";
    chrome.runtime.sendMessage({ type: "LCL_STOP_INSPECT" });
  });

  el("clearBtn").addEventListener("click", () => {
    lastResult = null;
    lastSession = null;
    lastCopilot = null;
    blockedOrigins = [];
    tsaAnchor = null;
    Object.keys(promiseFirstSeen).forEach((k) => delete promiseFirstSeen[k]);
    el("statusPill").textContent = "Cleared";
    el("verdictBadge").textContent = "INCONCLUSIVE";
    el("coverageBadge").textContent = "coverage: empty";
    el("summaryText").textContent = "Local session memory cleared.";
    el("darkPatternContainer").innerHTML = "";
    el("evidenceContainer").innerHTML = `<div class="muted">No observable evidence yet.</div>`;
    el("commitmentContainer").innerHTML = `<div class="muted">No refund, pricing, or auto-renewal commitments flagged.</div>`;
    el("defenseContainer").innerHTML = "";
    el("exitItemsContainer").innerHTML = "";
    el("exitSummary").textContent = "Local session cleared.";
    el("injectionContainer").innerHTML = "";
    el("mandateContainer").textContent = "All active consumer red lines intact.";
    el("promiseLockContainer").innerHTML = `<div class="muted">No commitments locked yet.</div>`;
    el("escapeRouteContainer").innerHTML = "";
    el("bingoGrid").innerHTML = "";
    el("deadlinesContainer").innerHTML = `<div class="muted">No deadlines calculated yet.</div>`;
    el("merchantMemoryBox").classList.add("hidden");
    el("runaroundBadge").textContent = "Runaround: 0/100";
    el("timeCostBadge").textContent = "Time cost: $0.00 (0m)";
    el("narrativePreview").textContent = "Run inspection to generate an issuer-tailored bank dispute statement.";
    el("narrativeChars").textContent = "0/1000";
    el("hashText").textContent = "—";
    el("tsaStatusLine").textContent = "RFC 3161 TSA Anchor: Not anchored (optional)";
    el("combinedHashRow").classList.add("hidden");
    el("iframeUnlockBox").classList.add("hidden");
  });

  el("capturePackBtn").addEventListener("click", () => {
    if (!lastSession) return;
    chrome.runtime.sendMessage({ type: "LCL_CAPTURE_EVIDENCE_SCREENSHOT" }, (res) => {
      if (!res?.ok || !res.dataUrl) {
        el("summaryText").textContent = "Screenshot failed — make sure the merchant tab is focused and try again.";
        return;
      }
      const b64 = res.dataUrl.split(",")[1] || "";
      const binStr = atob(b64);
      const pngBytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) pngBytes[i] = binStr.charCodeAt(i);
      const screenshotSha256 = sha256BytesHex(pngBytes);

      const boundResult = analyzeConversation(lastSession, {
        generatedAt: Date.now(),
        screenshotSha256,
      });
      renderResult(boundResult);

      const sealedZip = buildSealedEvidenceZip(boundResult, {
        screenshotBytes: pngBytes,
        issuer: selectedIssuer,
        tsaTokenBytes: tsaAnchor?.tokenBytes,
        tsaUrl: tsaAnchor?.tsaUrl,
        tsaTimestampUtc: tsaAnchor?.timestampUtc,
        copilotReport: lastCopilot || undefined,
        policySnapshot: activePolicySnapshot || undefined,
      });
      downloadFile(
        `livechatlens-sealed-${selectedIssuer}-${lastSession.sessionId}.zip`,
        sealedZip,
        "application/zip"
      );
    });
  });

  el("exportPdfBtn").addEventListener("click", () => {
    if (!lastResult || !lastSession) return;
    const pdfBytes = buildDisputeEvidencePdf(lastResult, {
      issuer: selectedIssuer,
      tsaTimestampUtc: tsaAnchor?.timestampUtc,
      tsaUrl: tsaAnchor?.tsaUrl,
    });
    downloadFile(
      `livechatlens-chargeback-${selectedIssuer}-${lastSession.sessionId}.pdf`,
      pdfBytes,
      "application/pdf"
    );
  });

  el("exportMdBtn").addEventListener("click", () => {
    if (!lastResult || !lastSession) return;
    downloadFile(
      `livechatlens-${lastSession.sessionId}.md`,
      formatSanitizedReceiptMarkdown(lastResult),
      "text/markdown;charset=utf-8"
    );
  });

  el("exportJsonBtn").addEventListener("click", () => {
    if (!lastResult || !lastSession) return;
    downloadFile(
      `livechatlens-${lastSession.sessionId}.json`,
      JSON.stringify({ analysis: lastResult, copilot: lastCopilot }, null, 2),
      "application/json;charset=utf-8"
    );
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === "LCL_PANEL_SNAPSHOT" && message.session) {
      lastSession = message.session;
      tsaAnchor = null;
      el("tsaStatusLine").textContent = "RFC 3161 TSA Anchor: Not anchored (optional)";
      const result = analyzeConversation(message.session, { generatedAt: Date.now() });
      renderResult(result);
    }
  });

  loadLocalStorage();
})();
