import type {
  AnalysisResult,
  ConversationSession,
  CopilotOptions,
  CopilotReport,
} from "../types.js";
import { assessExitReadiness } from "./exitguard.js";
import { buildPromiseLockChain } from "./promiselock.js";
import { compareChatWithPolicy } from "./policy.js";
import { detectAgentPromptInjection, evaluateConsumerMandate } from "./agentguard.js";
import { buildEscapeRoutePlan } from "./escaperoute.js";
import { computeRunaroundScore, computeTimeCost, scoreBotBingo } from "./engagement.js";

/**
 * Orchestrates the v2.2 Consumer Copilot layer on top of an existing AnalysisResult.
 * Strictly read-only and additive — never mutates verdict, evidence, or receipt hashes.
 */
export function buildCopilotReport(
  session: ConversationSession,
  result: AnalysisResult,
  options: CopilotOptions = {}
): CopilotReport {
  const exitGuard = assessExitReadiness(session, result);
  const promiseLocks = buildPromiseLockChain(result.commitments, options.firstSeenAt);
  const agentInjection = detectAgentPromptInjection(session);
  const mandate = evaluateConsumerMandate(session, result, options.mandate);
  const escapeRoute = buildEscapeRoutePlan(session, result, options.now);
  const bingo = scoreBotBingo(session);
  const timeCost = computeTimeCost(session, options.hourlyRateUsd ?? 35);
  const runaround = computeRunaroundScore(result, bingo, timeCost);
  const policy = options.policySnapshot
    ? compareChatWithPolicy(session, result, options.policySnapshot)
    : undefined;

  return {
    copilotVersion: "2.2.0",
    exitGuard,
    promiseLocks,
    agentInjection,
    mandate,
    escapeRoute,
    bingo,
    timeCost,
    runaround,
    policy,
  };
}
