import type {
  ConversationEvent,
  ConversationSession,
  ConversationTurn,
  SpeakerRole,
} from "./types.js";
import { isExplicitDisclosure } from "./signals/disclosure.js";
import { normalizeForDetection } from "./sanitizer.js";

const VISITOR_LABELS = /^(?:me|user|customer|visitor|you|client|我|用户|顾客|访客|买家|saya|pelanggan)$/i;
const SYSTEM_LABELS = /^(?:system|notice|banner|info|系统|提示|系统提示|notis|sistem)$/i;
const AI_LABELS = /\b(?:ai|bot|assistant|virtual|fin\s*ai|chatbot|pembantu\s*ai)\b|智能|机器|助手/i;
const AGENT_LABELS = /\b(?:live\s+agent|human\s+agent|support\s+specialist|customer\s+care\s+officer|representative|advisor)\b|(?:人工客服|真人客服|客服专员|pegawai\s+khidmat)/i;
const HANDOFF_NOTICES = [
  /\b(?:transfer(?:ring|red)?|connect(?:ing|ed)|handoff)\s+(?:you\s+)?to\s+(?:an?\s+)?(?:(?:human|live)\s+)?(?:(?:customer\s+service|support)\s+)?(?:agent|representative|specialist)\b/i,
  /\b(?:transfer|handoff) (?:started|initiated|in progress)\b/i,
  /转接|(?:人工客服|真人客服).{0,6}已加入/,
  /(?:menyambungkan anda|dipindahkan) kepada pegawai/i,
];

const LINE_PATTERN =
  /^(?:\[(\d{1,2}:\d{2}(?::\d{2})?)\]\s*)?([^:：\n]{1,42})[:：]\s*(.+)$/;

function inferRole(label: string): SpeakerRole {
  const trimmed = label.trim();
  if (VISITOR_LABELS.test(trimmed)) return "visitor";
  if (SYSTEM_LABELS.test(trimmed)) return "system";
  if (AI_LABELS.test(trimmed)) return "assistant";
  if (AGENT_LABELS.test(trimmed)) return "support_agent";
  return "unknown";
}

const DAY_MS = 24 * 60 * 60 * 1000;

function parseClockOffsetMs(clockText: string): number {
  const parts = clockText.split(":").map((n) => Number(n));
  const h = parts[0] ?? 0;
  const m = parts[1] ?? 0;
  const s = parts[2] ?? 0;
  return (h * 3600 + m * 60 + s) * 1000;
}

/**
 * Parses free-form pasted live-chat transcripts into a normalized ConversationSession.
 * Supports formats like:
 *   [10:04] AI Assistant: Hi! How can I help?
 *   Me: Can I get a full refund?
 *   客服专员 · Aina: 您好，请问订单号是多少？
 */
export function parseTranscriptText(
  rawText: string,
  options: { sessionId?: string; platformId?: string; startedAt?: number } = {}
): ConversationSession {
  const startedAt = options.startedAt ?? 1764200000000;
  const sessionId = options.sessionId ?? "pasted-session";
  const platformId = options.platformId ?? "pasted_transcript";

  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const turns: ConversationTurn[] = [];
  const observedEvents: ConversationEvent[] = [
    { id: "evt-open", type: "widget_opened", observedAt: startedAt, label: "Pasted transcript loaded" },
  ];

  let turnSeq = 1;
  let evtSeq = 1;
  let previousClock: number | undefined;
  let dayOffset = 0;
  const notes = ["Parsed from user-pasted plain text transcript."];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const match = LINE_PATTERN.exec(line);

    if (match) {
      const clock = match[1];
      const rawLabel = (match[2] ?? "").trim();
      const text = (match[3] ?? "").trim();
      const role = inferRole(rawLabel);
      if (clock) {
        const offset = parseClockOffsetMs(clock);
        if (previousClock !== undefined && offset < previousClock) {
          if (previousClock - offset > DAY_MS / 2) {
            dayOffset += DAY_MS;
            notes.push("Inferred midnight rollover at turn " + turnSeq + ".");
          } else {
            notes.push("Clock out of order at turn " + turnSeq + ", timing uncertain.");
          }
        }
        previousClock = offset;
      }
      // Without a new clock, retain the last observation rather than inventing a delay.
      const ts = startedAt + dayOffset + (previousClock ?? (i + 1) * 8000);

      if (role === "system") {
        const normalized = normalizeForDetection(text);
        const isHandoff = HANDOFF_NOTICES.some((re) => re.test(normalized));
        if (isHandoff || isExplicitDisclosure(normalized)) {
          observedEvents.push({
            id: `evt-sys-${evtSeq++}`,
            type: isHandoff ? "handoff_started" : "ai_disclosure_banner",
            turnId: `t${turnSeq}`,
            observedAt: ts,
            label: rawLabel,
            details: text,
          });
        }
      }

      turns.push({
        id: `t${turnSeq++}`,
        role,
        visibleLabel: role === "visitor" || role === "system" ? undefined : rawLabel,
        text,
        timestamp: ts,
      });
    } else if (turns.length > 0) {
      // Continuation line belongs to previous turn
      const prev = turns[turns.length - 1];
      if (prev) {
        prev.text = `${prev.text}\n${line}`;
      }
    } else {
      turns.push({
        id: `t${turnSeq++}`,
        role: "unknown",
        text: line,
        timestamp: startedAt + (i + 1) * 8000,
      });
    }
  }

  return {
    sessionId,
    platformId,
    adapterId: "transcript-parser-v1",
    startedAt,
    turns,
    observedEvents,
    coverage: {
      status: turns.length > 0 ? "full" : "empty",
      readableTurns: turns.length,
      notes,
    },
  };
}
