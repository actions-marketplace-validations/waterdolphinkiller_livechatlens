
import { assessExitReadiness } from "./exitguard.mjs";
import { buildPromiseLockChain } from "./promiselock.mjs";
import { compareChatWithPolicy } from "./policy.mjs";
import { detectAgentPromptInjection, evaluateConsumerMandate } from "./agentguard.mjs";
import { buildEscapeRoutePlan } from "./escaperoute.mjs";
import { computeRunaroundScore, computeTimeCost, scoreBotBingo } from "./engagement.mjs";

/**
 * Orchestrates the v2.2 Consumer Copilot layer on top of an existing AnalysisResult.
 * Strictly read-only and additive — never mutates verdict, evidence, or receipt hashes.
 */
export function buildCopilotReport(
  session,
  result,
  options = {}){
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
