import type {
  AnalysisResult,
  ConversationSession,
  ExitGuardItem,
  ExitGuardReport,
  ExitGuardUrgency,
} from "../types.js";
import { copilotFindAffirmed, copilotIsResponder, copilotNorm } from "./util.js";

/**
 * A1 — Exit Guard.
 * The most valuable evidence is usually lost in the last 10 seconds of a chat.
 * Detects "the chat is about to close" signals and checks whether the consumer
 * already holds the artefacts a bank / regulator will ask for.
 */

const EXIT_CLOSING_PATTERNS: RegExp[] = [
  /\b(?:is\s+there\s+anything\s+else\s+(?:i|we)\s+can|anything\s+else\s+(?:i|we)\s+can\s+(?:help|assist)|have\s+a\s+(?:great|good|nice|wonderful|lovely)\s+(?:day|evening|night|weekend)|thank(?:s|\s+you)\s+for\s+(?:contacting|chatting|reaching\s+out|your\s+patience\s+today)|this\s+(?:chat|conversation|session)\s+(?:will\s+)?(?:now\s+)?(?:be\s+)?(?:close|closed|end|ended|ending|expire)|(?:chat|conversation|session)\s+(?:has\s+)?(?:been\s+)?(?:ended|closed|resolved)|rate\s+(?:your|this|our)\s+(?:experience|conversation|chat|support)|how\s+(?:did\s+we\s+do|would\s+you\s+rate)|(?:take|complete)\s+(?:a|our)\s+(?:short\s+|quick\s+|brief\s+)?survey|marking\s+this\s+(?:case|ticket|chat)\s+(?:as\s+)?(?:resolved|closed))\b/i,
  /(?:还有其他(?:问题|需要|可以帮)|还有什么(?:可以|能)帮|感谢您的(?:咨询|耐心|来访|联系)|会话已结束|对话已结束|本次服务已结束|请为本次服务评分|满意度调查)/,
];

const EXIT_CASE_REF_PATTERNS: RegExp[] = [
  /\b(?:case|ticket|reference|ref|confirmation|claim|incident|request|rma)\s*(?:number|no\.?|#|id)?\s*(?:is|:|#)?\s*#?\s*(?=[A-Z-]*\d)[A-Z0-9][A-Z0-9-]{3,}\b/i,
  /(?:工单号|单号|案件编号|参考号|受理号|编号)\s*[:：为是]?\s*[A-Z0-9-]{4,}/i,
];

const EXIT_WRITTEN_PATTERNS: RegExp[] = [
  /\b(?:(?:sent|send|sending|emailed|email|e-mail)\s+(?:you\s+)?(?:a\s+|an\s+|the\s+)?(?:written\s+)?(?:confirmation|summary|copy|transcript|receipt)|confirmation\s+(?:email|e-mail)|you(?:'ll|\s+will)\s+(?:receive|get)\s+(?:a|an)\s+(?:confirmation|email|e-mail)|in\s+writing|written\s+confirmation)\b/i,
  /(?:邮件确认|书面确认|确认邮件|发送.{0,6}邮件)/,
];

const EXIT_HUMAN_APPROVAL_PATTERNS: RegExp[] = [
  /\b(?:approved\s+by\s+(?:my\s+|a\s+|our\s+)?(?:supervisor|manager|specialist|team\s+lead)|(?:supervisor|manager|team\s+lead)\s+(?:has\s+)?(?:approved|confirmed|signed\s+off)|human\s+(?:agent|specialist|team\s+member)\s+(?:has\s+)?(?:approved|confirmed|reviewed))\b/i,
  /(?:主管已(?:批准|确认)|经理已(?:批准|确认)|人工(?:已)?(?:审核|批准)通过)/,
];

const EXIT_TIMELINE_PATTERNS: RegExp[] = [
  /\bwithin\s+\d+\s*(?:-\s*\d+\s*)?(?:business\s+|working\s+)?(?:days?|hours?|weeks?)\b|\b\d+\s*(?:-|to)\s*\d+\s*(?:business\s+|working\s+)?days\b|\bby\s+(?:mon|tue|wed|thu|fri|sat|sun|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b/i,
  /\d+\s*(?:个)?(?:工作日|天|小时)内/,
];

const EXIT_AI_STATES = new Set([
  "AI_DISCLOSED",
  "AUTOMATION_LIKELY",
  "AI_ASSISTED_POSSIBLE",
  "INCONCLUSIVE",
  "MIXED_OR_HYBRID",
]);

function exitFindResponderTurns(session: ConversationSession, patterns: RegExp[]): string[] {
  const ids: string[] = [];
  for (const turn of session.turns) {
    if (!copilotIsResponder(turn)) continue;
    if (copilotFindAffirmed(copilotNorm(turn), patterns) >= 0) {
      ids.push(turn.id);
    }
  }
  return ids;
}

export function assessExitReadiness(
  session: ConversationSession,
  result: AnalysisResult
): ExitGuardReport {
  let closingTurnId: string | undefined;
  let closingSignal: string | undefined;

  const closedEvent = session.observedEvents.find(
    (e) => e.metadata && e.metadata.chatClosing === true
  );
  if (closedEvent) {
    closingSignal = closedEvent.label || "Chat closing UI detected";
    closingTurnId = closedEvent.turnId;
  }

  if (!closingSignal) {
    const nonVisitor = session.turns.filter((t) => t.role !== "visitor");
    const tail = nonVisitor.slice(-3);
    for (const turn of tail) {
      const norm = copilotNorm(turn);
      for (const re of EXIT_CLOSING_PATTERNS) {
        const m = re.exec(norm);
        if (m) {
          closingTurnId = turn.id;
          closingSignal = m[0];
          break;
        }
      }
      if (closingSignal) break;
    }
  }

  const closingDetected = Boolean(closingSignal);
  const commitments = result.commitments;
  const atStake =
    commitments.length > 0 || result.handoffFriction.detected || result.darkPatterns.length > 0;

  const items: ExitGuardItem[] = [];

  const caseIds = exitFindResponderTurns(session, EXIT_CASE_REF_PATTERNS);
  items.push({
    id: "case_reference",
    label: "Case / ticket number",
    status: !atStake ? "not_applicable" : caseIds.length > 0 ? "met" : "missing",
    turnIds: caseIds,
    why: "Banks and regulators ask for the merchant's own reference number first.",
    promptEn:
      "Before we finish, could you please give me the case or ticket number for this conversation?",
    promptZh: "结束前，请提供本次对话的工单号或案件编号。",
  });

  const writtenIds = exitFindResponderTurns(session, EXIT_WRITTEN_PATTERNS);
  items.push({
    id: "written_confirmation",
    label: "Written / email confirmation",
    status: !atStake ? "not_applicable" : writtenIds.length > 0 ? "met" : "missing",
    turnIds: writtenIds,
    why: "A merchant email confirming the outcome is the strongest single exhibit in a dispute.",
    promptEn:
      "Please email me a written confirmation of what was agreed in this chat (including amounts and dates), together with a transcript of this conversation.",
    promptZh: "请将本次对话中约定的内容（含金额和日期）通过邮件书面确认给我，并附上本次聊天记录。",
  });

  let approvalStatus: ExitGuardItem["status"] = "not_applicable";
  let approvalIds: string[] = [];
  if (commitments.length > 0) {
    const allHuman = commitments.every((c) => !EXIT_AI_STATES.has(c.speakerStateAtTurn));
    approvalIds = exitFindResponderTurns(session, EXIT_HUMAN_APPROVAL_PATTERNS);
    if (allHuman) {
      approvalStatus = "met";
      approvalIds = commitments.map((c) => c.turnId);
    } else {
      approvalStatus = approvalIds.length > 0 ? "met" : "missing";
    }
  }
  items.push({
    id: "human_approval",
    label: "Human approval of the promise",
    status: approvalStatus,
    turnIds: approvalIds,
    why: "Promises made while the responder was AI, automated or unidentified are the ones merchants most often walk back.",
    promptEn:
      "Can you confirm whether a human team member has reviewed and approved this resolution? If not, please have one confirm it in writing.",
    promptZh: "请确认这个处理方案是否已由人工客服审核批准？如果没有，请安排人工书面确认。",
  });

  const hasRefund = commitments.some((c) => c.category === "refund_guarantee");
  const timelineIds = hasRefund ? exitFindResponderTurns(session, EXIT_TIMELINE_PATTERNS) : [];
  items.push({
    id: "refund_timeline",
    label: "Refund date & payment method",
    status: !hasRefund ? "not_applicable" : timelineIds.length > 0 ? "met" : "missing",
    turnIds: timelineIds,
    why: "Without a stated date you cannot show the merchant missed its own deadline.",
    promptEn:
      "By what exact date should I expect the refund, and will it go back to my original payment method?",
    promptZh: "请问退款最晚哪天到账？会退回到我原来的付款方式吗？",
  });

  const applicable = items.filter((i) => i.status !== "not_applicable");
  const metCount = applicable.filter((i) => i.status === "met").length;
  const missingCount = applicable.length - metCount;

  let urgency: ExitGuardUrgency = "ok";
  if (missingCount > 0) {
    if (closingDetected && commitments.length > 0) urgency = "critical";
    else if (closingDetected) urgency = "warn";
    else urgency = "info";
  }

  let summary: string;
  if (applicable.length === 0) {
    summary = closingDetected
      ? "Chat appears to be closing. Nothing at stake was detected, so no exit checklist is needed."
      : "Nothing at stake detected yet — the exit checklist will activate when a promise, loop or dark pattern appears.";
  } else if (missingCount === 0) {
    summary = `Exit checklist complete (${metCount}/${applicable.length}). You hold the key artefacts.`;
  } else if (closingDetected) {
    summary = `The chat looks like it is closing and you are still missing ${missingCount} of ${applicable.length} items. Ask for them now — this is your last chance in this session.`;
  } else {
    summary = `Still missing ${missingCount} of ${applicable.length} exit items. Ask before the chat ends.`;
  }

  return {
    closingDetected,
    closingTurnId,
    closingSignal,
    urgency,
    metCount,
    applicableCount: applicable.length,
    items,
    summary,
  };
}
