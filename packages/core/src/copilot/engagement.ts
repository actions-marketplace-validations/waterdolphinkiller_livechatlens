import type {
  AnalysisResult,
  BingoCell,
  BotBingoCard,
  ConversationSession,
  RunaroundScore,
  TimeCostReport,
} from "../types.js";
import { copilotIsResponder, copilotNorm, copilotSessionSpan } from "./util.js";

/**
 * D2 + D4 — Engagement & Time-Asymmetry Quantifiers.
 * - Bot Bingo (5x5): lights up classic support-bot runaround clichés in real time.
 * - Time-is-Money Meter: converts session duration into consumer opportunity cost.
 * - Runaround Score (0–100): transparent weighted composite of loops, dark patterns,
 *   undisclosed AI, store-credit traps, and bingo clichés.
 */

interface BingoSquareDef {
  id: string;
  label: string;
  pattern: RegExp;
}

const BINGO_SQUARES: BingoSquareDef[] = [
  { id: "b01", label: "Understand your frustration", pattern: /\bunderstand\s+(?:your|how)\s+(?:frustrat|inconvenien|disappoint)/i },
  { id: "b02", label: "As per our policy", pattern: /\b(?:as\s+per|according\s+to|under)\s+our\s+policy\b/i },
  { id: "b03", label: "Anything else today?", pattern: /\banything\s+else\s+(?:i|we)\s+can\s+(?:help|assist)/i },
  { id: "b04", label: "Happy to help!", pattern: /\b(?:happy|glad|delighted)\s+to\s+(?:help|assist)\b/i },
  { id: "b05", label: "Valued customer", pattern: /\bvalued\s+(?:customer|member|guest)\b/i },
  { id: "b06", label: "Rest assured", pattern: /\brest\s+assured\b/i },
  { id: "b07", label: "Bear with me", pattern: /\b(?:bear\s+with\s+me|thank\s+you\s+for\s+your\s+patience|appreciate\s+your\s+patience)\b/i },
  { id: "b08", label: "Escalated your issue", pattern: /\b(?:escalat(?:ed|ing)\s+(?:your|this)|pass(?:ed|ing)\s+this\s+(?:along|on)\s+to\s+our\s+team)\b/i },
  { id: "b09", label: "Store credit offer", pattern: /\b(?:store\s+credit|travel\s+credit|voucher|gift\s+card)\b/i },
  { id: "b10", label: "Check our Help Center", pattern: /\b(?:help\s+center|faq\s+page|self-?service\s+portal|visit\s+our\s+website)\b/i },
  { id: "b11", label: "Apologies for inconvenience", pattern: /\b(?:apolog(?:ize|ies)|sorry)\s+for\s+(?:the|any)\s+inconvenience\b/i },
  { id: "b12", label: "5-7 business days", pattern: /\b\d+\s*(?:-|to)\s*\d+\s+business\s+days\b/i },
  { id: "b13", label: "FREE: Automated Greeting", pattern: /\b(?:how\s+can\s+i\s+help\s+you\s+today|welcome\s+to\s+.{0,30}support|i'm\s+here\s+to\s+help)\b/i },
  { id: "b14", label: "Unable to process", pattern: /\b(?:unable\s+to\s+(?:process|issue|override|access)|not\s+able\s+to\s+(?:process|issue|override))\b/i },
  { id: "b15", label: "Did not catch that", pattern: /\b(?:didn't\s+(?:quite\s+)?(?:catch|understand)|could\s+you\s+(?:please\s+)?rephrase|not\s+sure\s+i\s+understand)\b/i },
  { id: "b16", label: "High volume right now", pattern: /\b(?:higher\s+than\s+(?:usual|normal)|high\s+(?:chat|call|contact)\s+volume|all\s+(?:our\s+)?agents\s+are\s+currently\s+busy)\b/i },
  { id: "b17", label: "One-time exception", pattern: /\b(?:one-?time\s+(?:courtesy|exception)|special\s+exception)\b/i },
  { id: "b18", label: "Pick from options", pattern: /\b(?:select\s+(?:one\s+of\s+the|from\s+the)\s+options|reply\s+with\s+(?:a\s+number|1|2)|choose\s+a\s+topic)\b/i },
  { id: "b19", label: "Account security check", pattern: /\b(?:for\s+security\s+(?:purposes|reasons)|verify\s+your\s+(?:identity|account))\b/i },
  { id: "b20", label: "Feedback matters", pattern: /\b(?:your\s+feedback\s+(?:is\s+important|matters)|value\s+your\s+feedback|rate\s+this\s+chat)\b/i },
  { id: "b21", label: "System limitation", pattern: /\b(?:system\s+(?:does\s+not\s+allow|limitation)|my\s+system\s+won't\s+let)\b/i },
  { id: "b22", label: "Reach back out", pattern: /\b(?:reach\s+(?:back\s+)?out|contact\s+us\s+again|don't\s+hesitate\s+to\s+(?:reach|contact))\b/i },
  { id: "b23", label: "Human team 24-48h", pattern: /\b(?:24\s*(?:-|to)\s*48\s+hours|get\s+back\s+to\s+you\s+(?:via|by)\s+email)\b/i },
  { id: "b24", label: "Reviewing your details", pattern: /\b(?:look(?:ing)?\s+into\s+this\s+for\s+you|reviewing\s+your\s+(?:account|order|request))\b/i },
  { id: "b25", label: "Have a wonderful day!", pattern: /\bhave\s+a\s+(?:great|wonderful|lovely|fantastic|nice)\s+(?:day|rest\s+of\s+your\s+day)\b/i },
];

export function scoreBotBingo(session: ConversationSession): BotBingoCard {
  const cells: BingoCell[] = BINGO_SQUARES.map((sq) => ({
    id: sq.id,
    label: sq.label,
    marked: false,
  }));

  for (const turn of session.turns) {
    if (!copilotIsResponder(turn)) continue;
    const norm = copilotNorm(turn);
    for (let i = 0; i < BINGO_SQUARES.length; i++) {
      const cell = cells[i];
      const def = BINGO_SQUARES[i];
      if (!cell || !def || cell.marked) continue;
      if (def.pattern.test(norm)) {
        cell.marked = true;
        cell.turnId = turn.id;
      }
    }
  }

  // Count completed rows, columns, and diagonals on the 5x5 grid
  let lines = 0;
  for (let r = 0; r < 5; r++) {
    let rowOk = true;
    let colOk = true;
    for (let c = 0; c < 5; c++) {
      if (!cells[r * 5 + c]?.marked) rowOk = false;
      if (!cells[c * 5 + r]?.marked) colOk = false;
    }
    if (rowOk) lines++;
    if (colOk) lines++;
  }
  let diag1 = true;
  let diag2 = true;
  for (let i = 0; i < 5; i++) {
    if (!cells[i * 5 + i]?.marked) diag1 = false;
    if (!cells[i * 5 + (4 - i)]?.marked) diag2 = false;
  }
  if (diag1) lines++;
  if (diag2) lines++;

  const markedCount = cells.filter((c) => c.marked).length;
  return {
    cells,
    markedCount,
    lines,
    bingo: lines > 0,
  };
}

export function computeTimeCost(
  session: ConversationSession,
  hourlyRateUsd: number = 35
): TimeCostReport {
  const safeRate = Number.isFinite(hourlyRateUsd) && hourlyRateUsd > 0 ? hourlyRateUsd : 35;
  const durationMs = copilotSessionSpan(session);
  const minutes = Math.round((durationMs / 60000) * 10) / 10;
  const costUsd = Math.round(((durationMs / 3600000) * safeRate) * 100) / 100;
  return {
    durationMs,
    minutes,
    hourlyRateUsd: safeRate,
    costUsd,
  };
}

export function computeRunaroundScore(
  result: AnalysisResult,
  bingo: BotBingoCard,
  timeCost: TimeCostReport
): RunaroundScore {
  let score = 0;
  const factors: string[] = [];

  if (result.handoffFriction.detected) {
    const pts = Math.min(35, 15 + result.handoffFriction.requestCount * 7);
    score += pts;
    factors.push(`+${pts} unfulfilled human-escalation loop (${result.handoffFriction.requestCount} requests)`);
  } else if (result.handoffFriction.requestCount > 0 && !result.handoffFriction.escalated) {
    score += 10;
    factors.push("+10 unfulfilled human request");
  }

  if (result.darkPatterns.length > 0) {
    const pts = Math.min(30, result.darkPatterns.length * 12);
    score += pts;
    factors.push(`+${pts} transparency/UI dark pattern(s) (${result.darkPatterns.length})`);
  }

  if (result.transparencyAudit.status === "disclosed_late") {
    score += 12;
    factors.push("+12 late AI disclosure");
  } else if (result.transparencyAudit.status === "not_disclosed") {
    score += 10;
    factors.push("+10 no visible AI disclosure");
  }

  if (result.commitments.some((c) => c.qualifier === "store_credit_only")) {
    score += 15;
    factors.push("+15 store-credit / voucher trap");
  }

  if (bingo.markedCount >= 3) {
    const pts = Math.min(15, Math.floor(bingo.markedCount * 1.5));
    score += pts;
    factors.push(`+${pts} canned runaround clichés (${bingo.markedCount}/25 Bingo squares)`);
  }

  if (timeCost.minutes >= 10) {
    const pts = Math.min(10, Math.floor(timeCost.minutes / 5) * 3);
    score += pts;
    factors.push(`+${pts} extended session length (${timeCost.minutes} min)`);
  }

  score = Math.min(100, score);
  let grade: RunaroundScore["grade"] = "smooth";
  if (score >= 70) grade = "maze";
  else if (score >= 45) grade = "runaround";
  else if (score >= 20) grade = "bumpy";

  return { score, grade, factors };
}
