import type { AnalysisResult, ConversationSession, EscapeRoutePlan } from "../types.js";
import { copilotNorm, copilotTurnTs } from "./util.js";

/**
 * A3 — Human Escape Route Map.
 * Curated, community-extensible per-platform escalation playbooks.
 * Tracks which phrases the visitor already tried and recommends the next
 * untried escalation phrase without modifying the chat DOM (read-only copy).
 */

interface EscapePlaybook {
  hintSource: string;
  phrases: string[];
  fallbacks: string[];
}

const ESCAPE_PLAYBOOKS: Record<string, EscapePlaybook> = {
  intercom: {
    hintSource: "Intercom Fin community escalation playbook",
    phrases: [
      "Talk to a person",
      "This did not solve my issue — please connect me to a human support teammate",
      "I have a billing dispute and need a human supervisor plus a written case number",
    ],
    fallbacks: [
      "Click 'That didn't help' / thumbs-down on Fin's answer to trigger teammate routing.",
      "Ask for the official support email address if chat routing stays looped.",
    ],
  },
  zendesk: {
    hintSource: "Zendesk Messaging community escalation playbook",
    phrases: [
      "Speak to an agent",
      "None of these options match my issue — transfer to a live representative",
      "Please create a support ticket ID and escalate to a human billing specialist",
    ],
    fallbacks: [
      "Choose 'Billing' or 'Cancel / Dispute' rather than general FAQ paths.",
      "Request a ticket number so you can reply by email outside the bot.",
    ],
  },
  salesforce_agentforce: {
    hintSource: "Salesforce Agentforce / Einstein Bot escalation playbook",
    phrases: [
      "Agent",
      "Transfer to live support representative",
      "I request a human representative under consumer support escalation — please provide a case number",
    ],
    fallbacks: [
      "Short single-word keywords ('Agent', 'Representative') often bypass menu loops.",
      "If unavailable after hours, request an email case ID before closing.",
    ],
  },
  ada: {
    hintSource: "Ada CX community escalation playbook",
    phrases: [
      "Live agent",
      "My issue is not listed — connect me to human support",
      "Please escalate this refund/billing issue to a human specialist and confirm a ticket ID",
    ],
    fallbacks: [
      "Select 'No, I still need help' on Ada's resolution check.",
      "Avoid repeating the exact same phrase; switch to billing/dispute wording.",
    ],
  },
  sierra: {
    hintSource: "Sierra AI support escalation playbook",
    phrases: [
      "Please transfer me to a human agent",
      "I cannot resolve this with automated support — I need a human specialist to review my account",
      "Please log a formal case ID and provide direct human support contact details",
    ],
    fallbacks: [
      "Explicitly state that you have already tried self-service and need a policy/billing review.",
    ],
  },
  gorgias: {
    hintSource: "Gorgias Shopify store escalation playbook",
    phrases: [
      "Talk to a human",
      "Order refund issue — please route to a human support agent",
      "Please provide a support email and ticket number so a human can confirm in writing",
    ],
    fallbacks: [
      "Gorgias widgets usually show 'Talk to an agent' after picking an order issue.",
    ],
  },
  generic: {
    hintSource: "US live-chat general human-escalation playbook",
    phrases: [
      "Representative",
      "I need to speak with a live human agent about a billing/refund issue",
      "I have requested a human representative multiple times. Please provide a direct support email, phone number, or formal case ID.",
    ],
    fallbacks: [
      "State 'billing dispute' or 'unauthorized / unrefunded charge' to exit FAQ loops.",
      "Capture a Sealed Evidence ZIP if 2+ requests for a person go unfulfilled (relevant under CA AB 1609).",
    ],
  },
};

function escapeNormalizePhrase(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, " ").trim();
}

export function buildEscapeRoutePlan(
  session: ConversationSession,
  result: AnalysisResult,
  nowMs?: number
): EscapeRoutePlan {
  const platformId = session.platformId || "generic";
  const playbook = ESCAPE_PLAYBOOKS[platformId] || ESCAPE_PLAYBOOKS.generic;

  const friction = result.handoffFriction;
  const requestCount = friction.requestCount;
  const escalated = friction.escalated;

  const triedPhrases: string[] = [];
  let firstReqTs: number | undefined;
  const reqIdSet = new Set(friction.requestTurnIds);

  for (const turn of session.turns) {
    if (!reqIdSet.has(turn.id)) continue;
    const ts = copilotTurnTs(session, turn);
    if (firstReqTs === undefined || ts < firstReqTs) firstReqTs = ts;
    const cleaned = copilotNorm(turn).trim();
    if (cleaned) triedPhrases.push(cleaned.slice(0, 120));
  }

  const lastTurnTs =
    session.turns.length > 0
      ? copilotTurnTs(session, session.turns[session.turns.length - 1])
      : session.startedAt;
  const refNow = nowMs && nowMs >= lastTurnTs ? nowMs : lastTurnTs;
  const elapsedSinceFirstRequestMs =
    firstReqTs !== undefined ? Math.max(0, refNow - firstReqTs) : 0;

  const triedNorm = triedPhrases.map(escapeNormalizePhrase);
  let nextPhrase = playbook.phrases[0] || "Representative";
  for (const candidate of playbook.phrases) {
    const cNorm = escapeNormalizePhrase(candidate);
    const alreadyTried = triedNorm.some(
      (t) => t === cNorm || (cNorm.length >= 6 && t.includes(cNorm)) || (t.length >= 6 && cNorm.includes(t))
    );
    if (!alreadyTried) {
      nextPhrase = candidate;
      break;
    }
  }
  if (requestCount >= 2 && playbook.phrases.length > 0) {
    nextPhrase = playbook.phrases[playbook.phrases.length - 1] || nextPhrase;
  }

  let status: EscapeRoutePlan["status"] = "not_needed";
  if (escalated) {
    status = "escalated";
  } else if (friction.detected || requestCount >= 2) {
    status = "stuck";
  } else if (
    requestCount === 1 ||
    result.label === "AI_DISCLOSED" ||
    result.label === "AUTOMATION_LIKELY"
  ) {
    status = "in_progress";
  }

  return {
    platformId,
    requestCount,
    escalated,
    elapsedSinceFirstRequestMs,
    triedPhrases,
    nextPhrase,
    fallbacks: playbook.fallbacks,
    hintSource: playbook.hintSource,
    status,
  };
}
