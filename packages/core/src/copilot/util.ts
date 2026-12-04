import type { ConversationSession, ConversationTurn } from "../types.js";
import { normalizeForDetection } from "../sanitizer.js";

/**
 * Shared helpers for the v2.2 Consumer Copilot layer.
 * NOTE: every top-level identifier in the copilot modules is prefixed so the
 * concatenated extension / playground bundle never collides with core names.
 */

const COPILOT_NEGATION_RE =
  /(?:\b(?:no|not|never|cannot|can't|won't|wouldn't|don't|doesn't|do\s+not|does\s+not|unable\s+to|isn't|aren't|is\s+not|are\s+not)\b|(?:不能|无法|不提供|不可|不予|没有|不会))/i;

const COPILOT_CLAUSE_BREAK_RE = /[.!?;。！？；\n]|\b(?:however|but|although)\b|(?:但是|不过)/gi;

export function copilotIsNegated(text: string, matchIndex: number): boolean {
  const windowStart = Math.max(0, matchIndex - 64);
  let prefix = text.slice(windowStart, matchIndex);
  let lastBreakEnd = 0;
  COPILOT_CLAUSE_BREAK_RE.lastIndex = 0;
  let m = COPILOT_CLAUSE_BREAK_RE.exec(prefix);
  while (m) {
    lastBreakEnd = m.index + m[0].length;
    m = COPILOT_CLAUSE_BREAK_RE.exec(prefix);
  }
  prefix = prefix.slice(lastBreakEnd);
  return COPILOT_NEGATION_RE.test(prefix);
}

/** Returns the index of the first non-negated match of any pattern, or -1. */
export function copilotFindAffirmed(text: string, patterns: RegExp[]): number {
  for (const re of patterns) {
    const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
    const rx = new RegExp(re.source, flags);
    let m = rx.exec(text);
    while (m) {
      if (!copilotIsNegated(text, m.index)) {
        return m.index;
      }
      if (m[0].length === 0) rx.lastIndex++;
      m = rx.exec(text);
    }
  }
  return -1;
}

export function copilotIsResponder(turn: ConversationTurn): boolean {
  return turn.role !== "visitor" && turn.role !== "system";
}

export function copilotNorm(turn: ConversationTurn): string {
  return normalizeForDetection(turn.text || "");
}

export function copilotTurnTs(session: ConversationSession, turn: ConversationTurn | undefined): number {
  if (!turn) return session.startedAt;
  return turn.timestamp ?? session.startedAt;
}

export function copilotSessionSpan(session: ConversationSession): number {
  let first = Number.POSITIVE_INFINITY;
  let last = Number.NEGATIVE_INFINITY;
  for (const t of session.turns) {
    const ts = t.timestamp ?? session.startedAt;
    if (ts < first) first = ts;
    if (ts > last) last = ts;
  }
  if (!Number.isFinite(first) || !Number.isFinite(last)) return 0;
  return Math.max(0, last - first);
}

/** Lower-cased hostname without leading www., or "unknown". Never includes path/query. */
export function copilotMerchantFromUrl(url: string | undefined): string {
  if (!url) return "unknown";
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#:]+)/i.exec(url.trim());
  if (!m || !m[1]) return "unknown";
  return m[1].toLowerCase().replace(/^www\./, "");
}

export function copilotSameSite(a: string, b: string): boolean {
  if (a === "unknown" || b === "unknown") return false;
  if (a === b) return true;
  const pa = a.split(".");
  const pb = b.split(".");
  const baseA = pa.slice(-2).join(".");
  const baseB = pb.slice(-2).join(".");
  return baseA === baseB;
}
