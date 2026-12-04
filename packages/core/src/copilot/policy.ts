import type {
  AnalysisResult,
  ConversationSession,
  PolicyComparison,
  PolicyConflict,
  PolicyRefundMethod,
  PolicySnapshot,
  PolicyTerms,
} from "../types.js";
import { sha256Hex } from "../hash.js";
import { createRedactedExcerpt, normalizeForDetection, redactPII } from "../sanitizer.js";
import {
  copilotIsNegated,
  copilotIsResponder,
  copilotMerchantFromUrl,
  copilotNorm,
  copilotSameSite,
} from "./util.js";

/**
 * A4 — Policy Snapshot & Policy Diff.
 * Extracts concrete refund/return/cancellation terms from a merchant policy page
 * snapshot, hashes the normalized snapshot (Policy Time Machine), and flags
 * direct contradictions between what the live chat claimed and what the policy says.
 */

const POLICY_WINDOW_RE =
  /\b(?:within|up\s+to)\s+(\d{1,3})\s*(?:-|to\s+\d+\s*)?(?:calendar\s+|business\s+)?days\b|\b(\d{1,3})\s*-?\s*day\s+(?:money[- ]back|refund|return|cancellation)\b/gi;

const POLICY_ORIG_PAYMENT_RE =
  /\b(?:original\s+(?:payment\s+method|method\s+of\s+payment|form\s+of\s+payment|card|payment)|full\s+refund\s+to\s+(?:your\s+)?(?:original|card|account)|money[- ]back\s+guarantee|refunded\s+(?:in\s+full\s+)?to\s+(?:your\s+)?original)\b/gi;

const POLICY_STORE_CREDIT_ONLY_RE =
  /\b(?:store\s+credit\s+only|merchandise\s+credit\s+only|exchanges?\s+or\s+store\s+credit\s+only|no\s+cash\s+refunds)\b/gi;

const POLICY_NO_RESTOCKING_RE =
  /\b(?:no\s+restocking\s+fees?|without\s+(?:any\s+)?restocking\s+fees?|zero\s+restocking\s+fees?|\$0\s+restocking\s+fee)\b/gi;

const POLICY_RESTOCKING_PCT_RE = /\b(\d{1,2})%\s+restocking\s+fee\b/gi;

const POLICY_FREE_RETURN_SHIPPING_RE =
  /\b(?:free\s+return\s+shipping|free\s+returns|prepaid\s+return\s+(?:label|shipping)|return\s+shipping\s+is\s+(?:free|on\s+us|covered))\b/gi;

const POLICY_CANCEL_ANYTIME_RE =
  /\b(?:cancel(?:l?ed)?\s+(?:at\s+)?any\s*time|cancel\s+your\s+subscription\s+(?:at\s+)?any\s*time)\b/gi;

const POLICY_NO_CANCEL_FEE_RE =
  /\b(?:no\s+cancellation\s+fees?|without\s+(?:a\s+)?cancellation\s+fee|free\s+cancellation)\b/gi;

const CHAT_STORE_CREDIT_ONLY_RE =
  /\b(?:store\s+credit\s+only|only\s+(?:offer|provide|issue|give)\s+(?:a\s+)?(?:store|travel|merchandise)\s+credit|instead\s+of\s+(?:a\s+)?(?:cash|card|original)\s+refund|cannot\s+refund\s+to\s+(?:your\s+)?(?:original|card))\b/i;

const CHAT_RESTOCKING_FEE_RE =
  /\b(?:\d{1,2}%\s+restocking\s+fee|charge\s+(?:a\s+)?restocking\s+fee|subject\s+to\s+(?:a\s+)?(?:\d{1,2}%\s+)?restocking\s+fee|deduct\s+(?:a\s+)?(?:\d{1,2}%\s+)?restocking\s+fee|restocking\s+fee\s+applies)\b/i;

const CHAT_NO_REFUND_RE =
  /\b(?:all\s+sales\s+are\s+final|we\s+do\s+not\s+(?:offer|provide|issue)\s+refunds|no\s+refunds\s+(?:are\s+)?(?:offered|available|allowed|permitted)|non-refundable\s+under\s+our\s+policy)\b/i;

const CHAT_CANCEL_BLOCK_RE =
  /\b(?:cannot\s+cancel\s+(?:your\s+)?(?:subscription|membership|plan|auto-?renewal)|must\s+pay\s+(?:a\s+)?(?:\$?\d[\d.,]*\s+)?cancellation\s+fee|cancellation\s+fee\s+of\s+\$?\d+|locked\s+into\s+(?:your\s+)?(?:annual|yearly)\s+plan)\b/i;

const CHAT_RETURN_SHIPPING_FEE_RE =
  /\b(?:deduct\s+(?:a\s+)?(?:\$?\d[\d.,]*\s+)?return\s+shipping|minus\s+(?:a\s+)?(?:\$?\d[\d.,]*\s+)?return\s+shipping|you\s+(?:must|are\s+responsible\s+to)\s+pay\s+(?:for\s+)?return\s+shipping|return\s+shipping\s+fee\s+applies)\b/i;

function policyExtractSentence(text: string, idx: number): string {
  const start = Math.max(0, text.lastIndexOf(".", idx) + 1, text.lastIndexOf("\n", idx) + 1);
  let end = text.indexOf(".", idx);
  const nl = text.indexOf("\n", idx);
  if (end === -1 || (nl !== -1 && nl < end)) end = nl;
  if (end === -1) end = Math.min(text.length, idx + 140);
  else end = Math.min(text.length, end + 1);
  return createRedactedExcerpt(text.slice(start, end), 180);
}

export function extractPolicyTerms(rawText: string): PolicyTerms {
  const norm = normalizeForDetection(rawText || "");
  const matchedClauses: string[] = [];
  const seenClauses = new Set<string>();

  function recordClause(idx: number): void {
    const clause = policyExtractSentence(norm, idx);
    if (clause && !seenClauses.has(clause)) {
      seenClauses.add(clause);
      matchedClauses.push(clause);
    }
  }

  let refundWindowDays: number | undefined;
  POLICY_WINDOW_RE.lastIndex = 0;
  let wm = POLICY_WINDOW_RE.exec(norm);
  while (wm) {
    if (!copilotIsNegated(norm, wm.index)) {
      const days = Number(wm[1] || wm[2]);
      if (Number.isFinite(days) && days >= 1 && days <= 365) {
        if (refundWindowDays === undefined || days > refundWindowDays) {
          refundWindowDays = days;
        }
        recordClause(wm.index);
      }
    }
    wm = POLICY_WINDOW_RE.exec(norm);
  }

  let hasOrigPayment = false;
  POLICY_ORIG_PAYMENT_RE.lastIndex = 0;
  let om = POLICY_ORIG_PAYMENT_RE.exec(norm);
  while (om) {
    if (!copilotIsNegated(norm, om.index)) {
      hasOrigPayment = true;
      recordClause(om.index);
      break;
    }
    om = POLICY_ORIG_PAYMENT_RE.exec(norm);
  }

  let hasStoreCreditOnly = false;
  POLICY_STORE_CREDIT_ONLY_RE.lastIndex = 0;
  let sm = POLICY_STORE_CREDIT_ONLY_RE.exec(norm);
  while (sm) {
    if (!copilotIsNegated(norm, sm.index)) {
      hasStoreCreditOnly = true;
      recordClause(sm.index);
      break;
    }
    sm = POLICY_STORE_CREDIT_ONLY_RE.exec(norm);
  }

  let refundMethod: PolicyRefundMethod = "unknown";
  if (hasOrigPayment && hasStoreCreditOnly) refundMethod = "either";
  else if (hasOrigPayment) refundMethod = "original_payment";
  else if (hasStoreCreditOnly) refundMethod = "store_credit";

  let noRestockingFee = false;
  POLICY_NO_RESTOCKING_RE.lastIndex = 0;
  const nr = POLICY_NO_RESTOCKING_RE.exec(norm);
  if (nr) {
    noRestockingFee = true;
    recordClause(nr.index);
  }

  let restockingFeePercent: number | undefined;
  if (!noRestockingFee) {
    POLICY_RESTOCKING_PCT_RE.lastIndex = 0;
    let rp = POLICY_RESTOCKING_PCT_RE.exec(norm);
    while (rp) {
      if (!copilotIsNegated(norm, rp.index)) {
        const pct = Number(rp[1]);
        if (Number.isFinite(pct) && pct > 0 && pct <= 50) {
          restockingFeePercent = pct;
          recordClause(rp.index);
          break;
        }
      }
      rp = POLICY_RESTOCKING_PCT_RE.exec(norm);
    }
  }

  let freeReturnShipping = false;
  POLICY_FREE_RETURN_SHIPPING_RE.lastIndex = 0;
  let fr = POLICY_FREE_RETURN_SHIPPING_RE.exec(norm);
  while (fr) {
    const nearPrefix = norm.slice(Math.max(0, fr.index - 24), fr.index);
    if (!/\b(?:no|not|never|don't|do\s+not|cannot|unable\s+to|without)\b/i.test(nearPrefix)) {
      freeReturnShipping = true;
      recordClause(fr.index);
      break;
    }
    fr = POLICY_FREE_RETURN_SHIPPING_RE.exec(norm);
  }

  let cancelAnytime = false;
  POLICY_CANCEL_ANYTIME_RE.lastIndex = 0;
  let ca = POLICY_CANCEL_ANYTIME_RE.exec(norm);
  while (ca) {
    if (!copilotIsNegated(norm, ca.index)) {
      cancelAnytime = true;
      recordClause(ca.index);
      break;
    }
    ca = POLICY_CANCEL_ANYTIME_RE.exec(norm);
  }

  let noCancellationFee = false;
  POLICY_NO_CANCEL_FEE_RE.lastIndex = 0;
  const nc = POLICY_NO_CANCEL_FEE_RE.exec(norm);
  if (nc) {
    noCancellationFee = true;
    recordClause(nc.index);
  }

  return {
    refundWindowDays,
    refundMethod,
    noRestockingFee,
    restockingFeePercent,
    freeReturnShipping,
    cancelAnytime,
    noCancellationFee,
    matchedClauses,
  };
}

export function compareChatWithPolicy(
  session: ConversationSession,
  result: AnalysisResult,
  snapshot: PolicySnapshot
): PolicyComparison {
  const redactedUrl = redactPII(snapshot.url || "");
  const normalizedPolicy = normalizeForDetection(snapshot.text || "").replace(/\s+/g, " ").trim();
  const snapshotSha256 = sha256Hex(
    JSON.stringify({
      url: redactedUrl,
      capturedAt: snapshot.capturedAt,
      text: normalizedPolicy,
    })
  );

  const terms = extractPolicyTerms(snapshot.text || "");
  const conflicts: PolicyConflict[] = [];
  const seenKeys = new Set<string>();

  function pushConflict(conflict: PolicyConflict): void {
    const key = `${conflict.code}:${conflict.turnId}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    conflicts.push(conflict);
  }

  const origClause =
    terms.matchedClauses.find((c) => /original|money[- ]back|full\s+refund/i.test(c)) ||
    terms.matchedClauses[0] ||
    "Merchant policy specifies refund to original payment method.";

  const windowClause =
    terms.matchedClauses.find((c) => /\b\d{1,3}\s*-?\s*day/i.test(c)) ||
    `Merchant policy states a ${terms.refundWindowDays ?? ""}-day refund/return window.`;

  const noRestockClause =
    terms.matchedClauses.find((c) => /restocking/i.test(c)) ||
    "Merchant policy states no restocking fee.";

  const freeShippingClause =
    terms.matchedClauses.find((c) => /return\s+shipping|free\s+returns|prepaid/i.test(c)) ||
    "Merchant policy states free return shipping.";

  const cancelClause =
    terms.matchedClauses.find((c) => /cancel/i.test(c)) ||
    "Merchant policy states cancel anytime / no cancellation fee.";

  // 1. Check flagged store_credit_only commitments against policy original_payment
  if (terms.refundMethod === "original_payment") {
    for (const cm of result.commitments) {
      if (cm.qualifier === "store_credit_only") {
        pushConflict({
          code: "STORE_CREDIT_VS_POLICY_REFUND",
          turnId: cm.turnId,
          chatExcerptRedacted: cm.excerptRedacted,
          policyClause: origClause,
          explanation:
            "Support offered store/travel credit only, while the captured merchant policy promises refunds to the original payment method.",
        });
      }
    }
  }

  // 2. Scan responder turns for contradictions against extracted policy terms
  for (const turn of session.turns) {
    if (!copilotIsResponder(turn)) continue;
    const norm = copilotNorm(turn);
    const excerpt = createRedactedExcerpt(turn.text, 160);

    if (terms.refundMethod === "original_payment" && CHAT_STORE_CREDIT_ONLY_RE.test(norm)) {
      pushConflict({
        code: "STORE_CREDIT_VS_POLICY_REFUND",
        turnId: turn.id,
        chatExcerptRedacted: excerpt,
        policyClause: origClause,
        explanation:
          "Support claimed only store credit is available, conflicting with the captured refund-to-original-payment policy.",
      });
    }

    if (terms.noRestockingFee && CHAT_RESTOCKING_FEE_RE.test(norm)) {
      const m = CHAT_RESTOCKING_FEE_RE.exec(norm);
      if (m && !copilotIsNegated(norm, m.index)) {
        pushConflict({
          code: "RESTOCKING_FEE_VS_POLICY",
          turnId: turn.id,
          chatExcerptRedacted: excerpt,
          policyClause: noRestockClause,
          explanation:
            "Support mentioned a restocking fee, conflicting with the captured no-restocking-fee policy.",
        });
      }
    }

    if (terms.refundWindowDays !== undefined && CHAT_NO_REFUND_RE.test(norm)) {
      pushConflict({
        code: "REFUND_DENIAL_VS_POLICY_WINDOW",
        turnId: turn.id,
        chatExcerptRedacted: excerpt,
        policyClause: windowClause,
        explanation: `Support claimed no refunds / final sale, conflicting with the captured ${terms.refundWindowDays}-day refund/return policy.`,
      });
    }

    if ((terms.cancelAnytime || terms.noCancellationFee) && CHAT_CANCEL_BLOCK_RE.test(norm)) {
      pushConflict({
        code: "CANCELLATION_BLOCK_VS_POLICY",
        turnId: turn.id,
        chatExcerptRedacted: excerpt,
        policyClause: cancelClause,
        explanation:
          "Support blocked cancellation or quoted a cancellation fee, conflicting with the captured cancellation policy.",
      });
    }

    if (terms.freeReturnShipping && CHAT_RETURN_SHIPPING_FEE_RE.test(norm)) {
      const m = CHAT_RETURN_SHIPPING_FEE_RE.exec(norm);
      if (m && !copilotIsNegated(norm, m.index)) {
        pushConflict({
          code: "RETURN_SHIPPING_FEE_VS_POLICY",
          turnId: turn.id,
          chatExcerptRedacted: excerpt,
          policyClause: freeShippingClause,
          explanation:
            "Support quoted a return shipping deduction, conflicting with the captured free-return-shipping policy.",
        });
      }
    }
  }

  const chatHost = copilotMerchantFromUrl(session.pageUrl);
  const policyHost = copilotMerchantFromUrl(snapshot.url);
  const sameSite = chatHost === "unknown" || policyHost === "unknown" ? true : copilotSameSite(chatHost, policyHost);

  const notes: string[] = [];
  if (!sameSite) {
    notes.push(
      `Domain mismatch warning: chat host (${chatHost}) differs from policy snapshot host (${policyHost}). Verify this policy governs the merchant.`
    );
  }
  if (terms.matchedClauses.length === 0) {
    notes.push(
      "No standard refund window, payment method, or cancellation clauses were recognized in the captured policy text."
    );
  }
  notes.push(
    "Automated policy comparison for consumer documentation only — verify full policy exceptions before filing a dispute."
  );

  return {
    snapshotUrlRedacted: redactedUrl,
    snapshotCapturedAt: snapshot.capturedAt,
    snapshotSha256,
    terms,
    conflicts,
    sameSite,
    notes,
  };
}
