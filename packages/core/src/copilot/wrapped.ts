import type {
  AnalysisResult,
  ConversationSession,
  FollowUpDeadline,
  MerchantMemory,
  SessionDigest,
  SessionOutcome,
  SupportWrapped,
  TransparencyIndexEntry,
} from "../types.js";
import { computeRunaroundScore, computeTimeCost, scoreBotBingo } from "./engagement.js";
import { copilotIsResponder, copilotMerchantFromUrl, copilotNorm, copilotSessionSpan } from "./util.js";

/**
 * B1/B2 + D1 + D5 — Zero-Transcript Local Memory, Support Wrapped 2026 & AB 1609 Index.
 *
 * PRIVACY GUARANTEE: SessionDigest and TransparencyIndexEntry NEVER store raw chat
 * text, PII, or full URLs — only the merchant hostname and structured counters.
 */

const DAY_MS = 86400000;

const PROMISED_DAYS_RE =
  /\b(?:within\s+)?(?:\d+\s*(?:-|to)\s*)?(\d{1,2})\s+(?:(business|working)\s+)?days?\b/i;

export interface DigestOptions {
  outcome?: SessionOutcome;
  recoveredUsd?: number;
  merchant?: string;
}

export function buildSessionDigest(
  session: ConversationSession,
  result: AnalysisResult,
  options: DigestOptions = {}
): SessionDigest {
  const merchant = options.merchant || copilotMerchantFromUrl(session.pageUrl);
  const bingo = scoreBotBingo(session);
  const timeCost = computeTimeCost(session, 35);
  const runaround = computeRunaroundScore(result, bingo, timeCost);
  const d = new Date(session.startedAt || Date.now());
  const day = Number.isNaN(d.getTime()) ? "2026-12-01" : d.toISOString().slice(0, 10);

  return {
    digestVersion: "1.0.0",
    sessionId: result.receipt.sessionId,
    merchant,
    platformId: session.platformId,
    day,
    startedAt: session.startedAt,
    durationMs: copilotSessionSpan(session),
    verdict: result.label,
    transparencyStatus: result.transparencyAudit.status,
    handoffRequests: result.handoffFriction.requestCount,
    escalated: result.handoffFriction.escalated,
    darkPatternCodes: Array.from(new Set(result.darkPatterns.map((dp) => dp.code))),
    commitmentCategories: Array.from(new Set(result.commitments.map((c) => c.category))),
    storeCreditTrap: result.commitments.some((c) => c.qualifier === "store_credit_only"),
    bingoLines: bingo.lines,
    runaroundScore: runaround.score,
    outcome: options.outcome ?? "unknown",
    recoveredUsd: Math.max(0, Number(options.recoveredUsd || 0)),
  };
}

export function buildSupportWrapped(
  digests: SessionDigest[],
  year: number = 2026,
  hourlyRateUsd: number = 35
): SupportWrapped {
  const safeRate = Number.isFinite(hourlyRateUsd) && hourlyRateUsd > 0 ? hourlyRateUsd : 35;
  const yearPrefix = `${year}-`;
  const scoped = digests.filter((d) => !year || d.day.startsWith(yearPrefix));

  const merchantStats = new Map<string, { sum: number; count: number }>();
  const dpCounts = new Map<string, number>();

  let totalMs = 0;
  let handoffRequests = 0;
  let loopsDetected = 0;
  let undisclosedOrLateAi = 0;
  let darkPatterns = 0;
  let storeCreditTraps = 0;
  let recoveredUsd = 0;

  for (const d of scoped) {
    totalMs += Math.max(0, d.durationMs || 0);
    handoffRequests += d.handoffRequests || 0;
    if (d.handoffRequests >= 2 && !d.escalated) loopsDetected++;
    if (d.transparencyStatus === "disclosed_late" || d.transparencyStatus === "not_disclosed") {
      undisclosedOrLateAi++;
    }
    darkPatterns += d.darkPatternCodes.length;
    if (d.storeCreditTrap) storeCreditTraps++;
    recoveredUsd += d.recoveredUsd || 0;

    if (d.merchant && d.merchant !== "unknown") {
      const prev = merchantStats.get(d.merchant) || { sum: 0, count: 0 };
      prev.sum += d.runaroundScore || 0;
      prev.count += 1;
      merchantStats.set(d.merchant, prev);
    }

    for (const code of d.darkPatternCodes) {
      dpCounts.set(code, (dpCounts.get(code) || 0) + 1);
    }
  }

  let hardestMerchant: SupportWrapped["hardestMerchant"];
  for (const [merchant, stat] of merchantStats.entries()) {
    const avg = Math.round(stat.sum / stat.count);
    if (!hardestMerchant || avg > hardestMerchant.avgRunaround) {
      hardestMerchant = { merchant, avgRunaround: avg, sessions: stat.count };
    }
  }

  let mostCommonDarkPattern: string | undefined;
  let maxDp = 0;
  for (const [code, cnt] of dpCounts.entries()) {
    if (cnt > maxDp) {
      maxDp = cnt;
      mostCommonDarkPattern = code;
    }
  }

  const totalMinutes = Math.round((totalMs / 60000) * 10) / 10;
  const timeCostUsd = Math.round(((totalMs / 3600000) * safeRate) * 100) / 100;
  recoveredUsd = Math.round(recoveredUsd * 100) / 100;

  const badges: string[] = [];
  if (loopsDetected >= 3) badges.push("Maze Survivor");
  if (storeCreditTraps >= 2) badges.push("Voucher Dodger");
  if (recoveredUsd >= 100) badges.push("Receipt Warrior");
  if (undisclosedOrLateAi >= 2) badges.push("Bot Spotter");
  if (scoped.some((d) => d.bingoLines > 0)) badges.push("Bot Bingo Winner");
  if (badges.length === 0 && scoped.length > 0) badges.push("Evidence Keeper");

  const headline =
    scoped.length === 0
      ? `No local ${year} support sessions recorded yet.`
      : `In ${year}, you spent ${totalMinutes} min across ${scoped.length} support chat(s), requested a human ${handoffRequests} time(s), and flagged ${darkPatterns} dark pattern(s).`;

  return {
    year,
    sessions: scoped.length,
    merchants: merchantStats.size,
    totalMinutes,
    timeCostUsd,
    handoffRequests,
    loopsDetected,
    undisclosedOrLateAi,
    darkPatterns,
    storeCreditTraps,
    recoveredUsd,
    hardestMerchant,
    mostCommonDarkPattern,
    badges,
    headline,
  };
}

function wrappedSvgEsc(str: string): string {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Generates a self-contained, zero-PII, shareable Support Wrapped SVG card
 * (100% locally generated; safe to post to HN / Reddit / X).
 */
export function renderSupportWrappedSvg(wrapped: SupportWrapped): string {
  const hardest = wrapped.hardestMerchant
    ? `${wrapped.hardestMerchant.merchant} (Runaround ${wrapped.hardestMerchant.avgRunaround}/100)`
    : "None yet";
  const badgesLine = wrapped.badges.slice(0, 4).join("  ·  ") || "Local-First Consumer";

  return `<svg xmlns="http://www.w3.org/2000/svg" width="840" height="480" viewBox="0 0 840 480">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#070b14"/>
      <stop offset="55%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#172554"/>
    </linearGradient>
    <linearGradient id="accent" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
  </defs>
  <rect width="840" height="480" rx="24" fill="url(#bg)"/>
  <rect x="24" y="24" width="792" height="432" rx="18" fill="none" stroke="#38bdf8" stroke-opacity="0.28" stroke-width="1.5"/>
  <text x="52" y="72" fill="#7dd3fc" font-family="ui-monospace,Menlo,monospace" font-size="14" font-weight="700" letter-spacing="2">LIVECHATLENS · 100% LOCAL · ZERO TRANSCRIPT DATA</text>
  <text x="52" y="116" fill="#f8fafc" font-family="-apple-system,Inter,Segoe UI,sans-serif" font-size="34" font-weight="800">Support Chat Wrapped ${wrapped.year}</text>
  <rect x="52" y="132" width="180" height="4" rx="2" fill="url(#accent)"/>

  <rect x="52" y="160" width="175" height="96" rx="12" fill="#0f172a" stroke="#334155"/>
  <text x="68" y="190" fill="#94a3b8" font-family="-apple-system,sans-serif" font-size="12">TIME IN SUPPORT</text>
  <text x="68" y="226" fill="#38bdf8" font-family="-apple-system,sans-serif" font-size="28" font-weight="800">${wrapped.totalMinutes} min</text>
  <text x="68" y="245" fill="#64748b" font-family="ui-monospace,monospace" font-size="11">~$${wrapped.timeCostUsd.toFixed(2)} time cost</text>

  <rect x="241" y="160" width="175" height="96" rx="12" fill="#0f172a" stroke="#334155"/>
  <text x="257" y="190" fill="#94a3b8" font-family="-apple-system,sans-serif" font-size="12">HUMAN REQUESTS</text>
  <text x="257" y="226" fill="#fbbf24" font-family="-apple-system,sans-serif" font-size="28" font-weight="800">${wrapped.handoffRequests}</text>
  <text x="257" y="245" fill="#64748b" font-family="ui-monospace,monospace" font-size="11">${wrapped.loopsDetected} loop(s) detected</text>

  <rect x="430" y="160" width="175" height="96" rx="12" fill="#0f172a" stroke="#334155"/>
  <text x="446" y="190" fill="#94a3b8" font-family="-apple-system,sans-serif" font-size="12">DARK PATTERNS</text>
  <text x="446" y="226" fill="#fb7185" font-family="-apple-system,sans-serif" font-size="28" font-weight="800">${wrapped.darkPatterns}</text>
  <text x="446" y="245" fill="#64748b" font-family="ui-monospace,monospace" font-size="11">${wrapped.undisclosedOrLateAi} late/hidden AI</text>

  <rect x="619" y="160" width="169" height="96" rx="12" fill="#0f172a" stroke="#334155"/>
  <text x="635" y="190" fill="#94a3b8" font-family="-apple-system,sans-serif" font-size="12">RECOVERED</text>
  <text x="635" y="226" fill="#34d399" font-family="-apple-system,sans-serif" font-size="28" font-weight="800">$${wrapped.recoveredUsd.toFixed(0)}</text>
  <text x="635" y="245" fill="#64748b" font-family="ui-monospace,monospace" font-size="11">${wrapped.storeCreditTraps} voucher trap(s)</text>

  <rect x="52" y="276" width="736" height="84" rx="12" fill="#1e293b" fill-opacity="0.7" stroke="#475569" stroke-opacity="0.5"/>
  <text x="72" y="306" fill="#94a3b8" font-family="-apple-system,sans-serif" font-size="12">TOUGHEST SUPPORT EXPERIENCE</text>
  <text x="72" y="336" fill="#f8fafc" font-family="-apple-system,sans-serif" font-size="20" font-weight="700">${wrappedSvgEsc(hardest)}</text>

  <text x="52" y="398" fill="#6ee7b7" font-family="ui-monospace,Menlo,monospace" font-size="14" font-weight="600">${wrappedSvgEsc(badgesLine)}</text>
  <text x="52" y="432" fill="#64748b" font-family="ui-monospace,Menlo,monospace" font-size="12">${wrapped.sessions} session(s) · ${wrapped.merchants} merchant(s) · github.com/waterdolphinkiller/livechatlens</text>
</svg>`;
}

export function buildMerchantMemory(
  digests: SessionDigest[],
  merchantOrUrl: string
): MerchantMemory {
  const merchant = merchantOrUrl.includes("://")
    ? copilotMerchantFromUrl(merchantOrUrl)
    : merchantOrUrl.toLowerCase().replace(/^www\./, "");

  const past = digests
    .filter((d) => d.merchant === merchant && merchant !== "unknown")
    .sort((a, b) => b.startedAt - a.startedAt);

  if (past.length === 0) {
    return {
      merchant,
      previousSessions: 0,
      openPromises: 0,
      storeCreditTraps: 0,
      avgRunaround: 0,
      summary: `First recorded support session with ${merchant}.`,
    };
  }

  const openPromises = past.filter(
    (d) =>
      d.commitmentCategories.length > 0 &&
      (d.outcome === "unknown" || d.outcome === "pending")
  ).length;
  const storeCreditTraps = past.filter((d) => d.storeCreditTrap).length;
  const avgRunaround = Math.round(
    past.reduce((acc, d) => acc + (d.runaroundScore || 0), 0) / past.length
  );
  const lastSeenAt = past[0]?.startedAt;
  const lastDay = past[0]?.day || "recently";

  const parts = [`${past.length} prior session(s) with ${merchant} (last: ${lastDay}, avg runaround ${avgRunaround}/100).`];
  if (openPromises > 0) {
    parts.push(`${openPromises} prior session(s) still have unconfirmed/pending promises.`);
  }
  if (storeCreditTraps > 0) {
    parts.push(`Store-credit trap seen ${storeCreditTraps} time(s) previously.`);
  }

  return {
    merchant,
    previousSessions: past.length,
    lastSeenAt,
    openPromises,
    storeCreditTraps,
    avgRunaround,
    summary: parts.join(" "),
  };
}

/**
 * Computes actionable consumer follow-up deadlines from promised SLAs plus
 * standard US billing-dispute windows (FCBA 60-day billing-error reminder &
 * 120-day card-network dispute reminder). Informational only — not legal advice.
 */
export function buildFollowUpDeadlines(
  session: ConversationSession,
  result: AnalysisResult
): FollowUpDeadline[] {
  const baseTs = session.startedAt || Date.now();
  const deadlines: FollowUpDeadline[] = [];

  let promisedCalendarDays: number | undefined;
  let promiseBasis = "";

  for (const turn of session.turns) {
    if (!copilotIsResponder(turn)) continue;
    const norm = copilotNorm(turn);
    const m = PROMISED_DAYS_RE.exec(norm);
    if (m && m[1]) {
      const n = Number(m[1]);
      if (Number.isFinite(n) && n >= 1 && n <= 30) {
        const isBusiness = Boolean(m[2]);
        // Approximate business days as ceil(n * 7 / 5) calendar days
        const calDays = isBusiness ? Math.ceil((n * 7) / 5) : n;
        if (promisedCalendarDays === undefined || calDays > promisedCalendarDays) {
          promisedCalendarDays = calDays;
          promiseBasis = `Responder quoted "${m[0]}" in turn ${turn.id}.`;
        }
      }
    }
  }

  if (promisedCalendarDays !== undefined) {
    deadlines.push({
      id: "dl-merchant-sla",
      title: `Check merchant promised SLA (+${promisedCalendarDays}d)`,
      dueAt: baseTs + promisedCalendarDays * DAY_MS,
      basis: promiseBasis,
      kind: "merchant_promise",
    });
  }

  if (result.commitments.length > 0 || result.handoffFriction.detected) {
    deadlines.push({
      id: "dl-fcba-60",
      title: "US FCBA 60-day billing-error window (from statement date)",
      dueAt: baseTs + 60 * DAY_MS,
      basis:
        "Reference reminder based on session date; verify your exact credit-card statement date (not legal advice).",
      kind: "fcba_billing_error",
    });
    deadlines.push({
      id: "dl-network-120",
      title: "Card-network dispute reference window (~120 days)",
      dueAt: baseTs + 120 * DAY_MS,
      basis:
        "Typical Visa/Mastercard/Amex dispute reference window from transaction or expected delivery date.",
      kind: "network_dispute_window",
    });
  }

  return deadlines;
}

/**
 * D5 — Builds a zero-transcript, structured entry suitable for community PR
 * submission to the public 2027 US Live-Chat AI Transparency Index.
 */
export function buildTransparencyIndexEntry(
  session: ConversationSession,
  result: AnalysisResult,
  merchantOverride?: string
): TransparencyIndexEntry {
  const merchant = merchantOverride || copilotMerchantFromUrl(session.pageUrl);
  return {
    merchant,
    platformId: session.platformId,
    verdict: result.label,
    transparencyStatus: result.transparencyAudit.status,
    disclosedFirstTurn: result.transparencyAudit.status === "disclosed_first_turn",
    handoffRequests: result.handoffFriction.requestCount,
    routedToHuman: result.handoffFriction.escalated,
    darkPatternCodes: Array.from(new Set(result.darkPatterns.map((d) => d.code))),
    receiptSha256: result.receipt.sha256,
  };
}
