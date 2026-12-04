export type SpeakerRole =
  | "visitor"
  | "support_agent"
  | "assistant"
  | "system"
  | "unknown";

export interface ConversationTurn {
  id: string;
  role: SpeakerRole;
  text: string;
  timestamp?: number;
  visibleLabel?: string;
  sourceElement?: string;
  metadata?: Record<string, string | number | boolean>;
}

export type ConversationEventType =
  | "widget_opened"
  | "ai_disclosure_banner"
  | "handoff_started"
  | "agent_joined"
  | "agent_left"
  | "menu_rendered"
  | "unknown";

export interface ConversationEvent {
  id: string;
  type: ConversationEventType;
  observedAt: number;
  label?: string;
  turnId?: string;
  details?: string;
  metadata?: Record<string, string | number | boolean>;
}

export type CoverageStatus =
  | "full"
  | "partial"
  | "blocked_cross_origin_iframe"
  | "blocked_closed_shadow_dom"
  | "empty";

export interface ConversationCoverage {
  status: CoverageStatus;
  readableTurns: number;
  iframeDetected?: boolean;
  shadowDomDetected?: boolean;
  blockedIframeOrigins?: string[];
  notes?: string[];
}

export interface ConversationSession {
  sessionId: string;
  platformId: string;
  adapterId: string;
  pageUrl?: string;
  startedAt: number;
  turns: ConversationTurn[];
  observedEvents: ConversationEvent[];
  coverage: ConversationCoverage;
}

export type VerdictLabel =
  | "AI_DISCLOSED"
  | "AUTOMATION_LIKELY"
  | "AI_ASSISTED_POSSIBLE"
  | "HUMAN_HANDOFF_OBSERVED"
  | "HUMAN_AGENT_INDICATED"
  | "MIXED_OR_HYBRID"
  | "INCONCLUSIVE";

export type EvidenceLevel = "direct" | "strong" | "moderate" | "weak" | "insufficient";

export type EvidenceStrength = "direct" | "strong" | "weak";

export type EvidenceDirection =
  | "ai_disclosure"
  | "automation"
  | "human_handoff"
  | "human_identity"
  | "ai_language"
  | "contradiction";

export type EvidenceSource =
  | "visible_ui"
  | "platform_adapter"
  | "conversation_pattern"
  | "local_model";

export interface EvidenceItem {
  id: string;
  code: string;
  direction: EvidenceDirection;
  strength: EvidenceStrength;
  observedAt: number;
  turnIds: string[];
  excerptRedacted?: string;
  explanation: string;
  alternativeExplanation?: string;
  source: EvidenceSource;
  modelVersion?: string;
}

export interface TimelineEntry {
  observedAt: number;
  kind: "event" | "evidence" | "commitment" | "dark_pattern";
  title: string;
  detail: string;
  turnIds: string[];
  strength?: EvidenceStrength;
}

export type TransparencyStatus =
  | "disclosed_first_turn"
  | "disclosed_late"
  | "not_disclosed"
  | "not_applicable";

export interface TransparencyAudit {
  status: TransparencyStatus;
  firstResponderTurnId?: string;
  disclosureTurnId?: string;
  firstResponderIndex?: number;
  disclosureIndex?: number;
  machineReadableMarkers: string[];
  notes: string[];
}

export type DarkPatternCode =
  | "LOW_VISIBILITY_DISCLOSURE"
  | "ANTHROPOMORPHIC_MASKING"
  | "HANDOFF_LOOP_FRICTION"
  | "BURIED_TOS_DISCLOSURE"
  | "FAKE_HUMAN_HANDOFF";

export interface DarkPatternFlag {
  id: string;
  code: DarkPatternCode;
  observedAt: number;
  turnIds: string[];
  explanation: string;
}

export interface HandoffFrictionReport {
  detected: boolean;
  requestCount: number;
  requestTurnIds: string[];
  escalated: boolean;
  summary: string;
}

export type CommitmentCategory =
  | "pricing_quote"
  | "refund_guarantee"
  | "cancellation_terms"
  | "policy_exception"
  | "deadline_promise";

export type CommitmentQualifier = "unconditional" | "conditional" | "store_credit_only";

export interface CommitmentFlag {
  id: string;
  turnId: string;
  observedAt: number;
  category: CommitmentCategory;
  qualifier: CommitmentQualifier;
  qualifierNote?: string;
  excerptRedacted: string;
  speakerStateAtTurn: VerdictLabel;
  riskNote: string;
}

export interface DefensePrompt {
  id: string;
  purpose: "verify_commitment" | "request_human" | "confirm_disclosure" | "escalate_loop";
  title: string;
  en: string;
  zh: string;
  ms: string;
}

export interface EvidenceReceipt {
  receiptVersion: string;
  generatedAt: number;
  sessionId: string;
  platformId: string;
  pageUrlRedacted?: string;
  verdict: VerdictLabel;
  evidenceLevel: EvidenceLevel;
  transparencyStatus: TransparencyStatus;
  redactedTurnCount: number;
  evidenceCount: number;
  commitmentCount: number;
  darkPatternCount: number;
  sha256: string;
  screenshotSha256?: string;
  combinedSha256?: string;
}

export interface AnalyzeOptions {
  generatedAt?: number;
  minTurnsForNonDirectVerdict?: number;
  screenshotSha256?: string;
}

export interface AnalysisResult {
  label: VerdictLabel;
  evidenceLevel: EvidenceLevel;
  summary: string;
  evidence: EvidenceItem[];
  timeline: TimelineEntry[];
  transparencyAudit: TransparencyAudit;
  handoffFriction: HandoffFrictionReport;
  darkPatterns: DarkPatternFlag[];
  commitments: CommitmentFlag[];
  defensePrompts: DefensePrompt[];
  limitations: string[];
  coverage: ConversationCoverage;
  abstentionReason?: string;
  receipt: EvidenceReceipt;
}

// ---------------------------------------------------------------------------
// v2.2 Consumer Copilot layer (never changes the verdict / fusion scoring)
// ---------------------------------------------------------------------------

export type ExitGuardItemId =
  | "case_reference"
  | "written_confirmation"
  | "human_approval"
  | "refund_timeline";

export type ExitGuardItemStatus = "met" | "missing" | "not_applicable";

export interface ExitGuardItem {
  id: ExitGuardItemId;
  label: string;
  status: ExitGuardItemStatus;
  turnIds: string[];
  why: string;
  promptEn: string;
  promptZh: string;
}

export type ExitGuardUrgency = "ok" | "info" | "warn" | "critical";

export interface ExitGuardReport {
  closingDetected: boolean;
  closingTurnId?: string;
  closingSignal?: string;
  urgency: ExitGuardUrgency;
  metCount: number;
  applicableCount: number;
  items: ExitGuardItem[];
  summary: string;
}

export interface PromiseLock {
  seq: number;
  commitmentId: string;
  turnId: string;
  category: CommitmentCategory;
  qualifier: CommitmentQualifier;
  lockedAt: number;
  excerptRedacted: string;
  lockSha256: string;
  chainSha256: string;
}

export interface PromiseLockChain {
  locks: PromiseLock[];
  headSha256: string;
}

export type PolicyRefundMethod = "original_payment" | "store_credit" | "either" | "unknown";

export interface PolicyTerms {
  refundWindowDays?: number;
  refundMethod: PolicyRefundMethod;
  noRestockingFee: boolean;
  restockingFeePercent?: number;
  freeReturnShipping: boolean;
  cancelAnytime: boolean;
  noCancellationFee: boolean;
  matchedClauses: string[];
}

export interface PolicySnapshot {
  url: string;
  title?: string;
  capturedAt: number;
  text: string;
}

export type PolicyConflictCode =
  | "STORE_CREDIT_VS_POLICY_REFUND"
  | "RESTOCKING_FEE_VS_POLICY"
  | "REFUND_DENIAL_VS_POLICY_WINDOW"
  | "CANCELLATION_BLOCK_VS_POLICY"
  | "RETURN_SHIPPING_FEE_VS_POLICY";

export interface PolicyConflict {
  code: PolicyConflictCode;
  turnId: string;
  chatExcerptRedacted: string;
  policyClause: string;
  explanation: string;
}

export interface PolicyComparison {
  snapshotUrlRedacted: string;
  snapshotCapturedAt: number;
  snapshotSha256: string;
  terms: PolicyTerms;
  conflicts: PolicyConflict[];
  sameSite: boolean;
  notes: string[];
}

export type AgentInjectionCode =
  | "INSTRUCTION_OVERRIDE"
  | "AGENT_DIRECTED_COMMAND"
  | "CHAT_TEMPLATE_TOKENS"
  | "CONCEAL_FROM_USER"
  | "HIDDEN_TEXT_PAYLOAD";

export interface AgentInjectionFinding {
  code: AgentInjectionCode;
  turnId: string;
  hidden: boolean;
  excerptRedacted: string;
  explanation: string;
}

export interface AgentInjectionReport {
  detected: boolean;
  findings: AgentInjectionFinding[];
  summary: string;
}

export interface ConsumerMandate {
  noStoreCredit?: boolean;
  refundToOriginalPayment?: boolean;
  noFees?: boolean;
  noNewSubscription?: boolean;
}

export type MandateRuleId = "noStoreCredit" | "refundToOriginalPayment" | "noFees" | "noNewSubscription";

export interface MandateViolation {
  rule: MandateRuleId;
  status: "offered" | "accepted";
  offerTurnId: string;
  acceptanceTurnId?: string;
  offerExcerptRedacted: string;
  explanation: string;
}

export interface MandateReport {
  active: boolean;
  violations: MandateViolation[];
  acceptedCount: number;
  summary: string;
}

export interface EscapeRoutePlan {
  platformId: string;
  requestCount: number;
  escalated: boolean;
  elapsedSinceFirstRequestMs: number;
  triedPhrases: string[];
  nextPhrase: string;
  fallbacks: string[];
  hintSource: string;
  status: "not_needed" | "in_progress" | "stuck" | "escalated";
}

export interface BingoCell {
  id: string;
  label: string;
  marked: boolean;
  turnId?: string;
}

export interface BotBingoCard {
  cells: BingoCell[];
  markedCount: number;
  lines: number;
  bingo: boolean;
}

export interface TimeCostReport {
  durationMs: number;
  minutes: number;
  hourlyRateUsd: number;
  costUsd: number;
}

export interface RunaroundScore {
  score: number;
  grade: "smooth" | "bumpy" | "runaround" | "maze";
  factors: string[];
}

export type SessionOutcome = "unknown" | "resolved_refund" | "resolved_credit" | "denied" | "pending";

export interface SessionDigest {
  digestVersion: string;
  sessionId: string;
  merchant: string;
  platformId: string;
  day: string;
  startedAt: number;
  durationMs: number;
  verdict: VerdictLabel;
  transparencyStatus: TransparencyStatus;
  handoffRequests: number;
  escalated: boolean;
  darkPatternCodes: DarkPatternCode[];
  commitmentCategories: CommitmentCategory[];
  storeCreditTrap: boolean;
  bingoLines: number;
  runaroundScore: number;
  outcome: SessionOutcome;
  recoveredUsd: number;
}

export interface SupportWrapped {
  year: number;
  sessions: number;
  merchants: number;
  totalMinutes: number;
  timeCostUsd: number;
  handoffRequests: number;
  loopsDetected: number;
  undisclosedOrLateAi: number;
  darkPatterns: number;
  storeCreditTraps: number;
  recoveredUsd: number;
  hardestMerchant?: { merchant: string; avgRunaround: number; sessions: number };
  mostCommonDarkPattern?: string;
  badges: string[];
  headline: string;
}

export interface MerchantMemory {
  merchant: string;
  previousSessions: number;
  lastSeenAt?: number;
  openPromises: number;
  storeCreditTraps: number;
  avgRunaround: number;
  summary: string;
}

export interface FollowUpDeadline {
  id: string;
  title: string;
  dueAt: number;
  basis: string;
  kind: "merchant_promise" | "fcba_billing_error" | "network_dispute_window" | "follow_up";
}

export interface TransparencyIndexEntry {
  merchant: string;
  platformId: string;
  verdict: VerdictLabel;
  transparencyStatus: TransparencyStatus;
  disclosedFirstTurn: boolean;
  handoffRequests: number;
  routedToHuman: boolean;
  darkPatternCodes: DarkPatternCode[];
  receiptSha256: string;
}

export interface CopilotReport {
  copilotVersion: string;
  exitGuard: ExitGuardReport;
  promiseLocks: PromiseLockChain;
  agentInjection: AgentInjectionReport;
  mandate: MandateReport;
  escapeRoute: EscapeRoutePlan;
  bingo: BotBingoCard;
  timeCost: TimeCostReport;
  runaround: RunaroundScore;
  policy?: PolicyComparison;
}

export interface CopilotOptions {
  now?: number;
  hourlyRateUsd?: number;
  mandate?: ConsumerMandate;
  policySnapshot?: PolicySnapshot;
  firstSeenAt?: Record<string, number>;
}
