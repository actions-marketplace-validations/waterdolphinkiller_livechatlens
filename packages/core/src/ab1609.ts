import type { AnalysisResult } from "./types.js";

/**
 * California AB 1609 ("Right to Human Customer Service Act") duty checks for one chat.
 *
 * The law (as reported; check the chaptered text before relying on it) applies only to
 * businesses with more than $500 million in gross annual revenue that sell goods or services
 * to California consumers. Covered businesses must say when a customer is talking to a
 * chatbot, must not present a chatbot as a human, and must route the customer to a live
 * person on request. Only public prosecutors can enforce it; there is no private right of
 * action. This module reports what a transcript shows for each duty. It does not decide
 * whether the business is covered or whether the law was broken.
 */

export type Ab1609DutyStatus = "met" | "not_met" | "not_tested" | "not_applicable";

export interface Ab1609Duty {
  id: string;
  status: Ab1609DutyStatus;
  detail: string;
}

export interface Ab1609Assessment {
  duties: Ab1609Duty[];
  automatedFirstResponder: boolean;
  scope: typeof AB1609_SCOPE;
}

export const AB1609_SCOPE = {
  law: "California AB 1609 (2026), customer service chatbots",
  status: "Reported as chaptered in September 2026 (Chapter 733, Statutes of 2026) and effective January 1, 2027. Confirm against the chaptered text on leginfo.legislature.ca.gov.",
  coveredBusinesses: "Only businesses with more than $500 million in gross annual revenue that sell goods or services to California consumers.",
  duties: [
    "Disclose that the customer is interacting with a chatbot.",
    "Do not represent a customer service chatbot as a human.",
    "Route the customer to a live person when they ask for one.",
  ],
  enforcement: "Public prosecutors only (for example the Attorney General). There is no private right of action, so a consumer cannot sue under this law directly.",
  penalties: "Reported civil penalties of up to $5,000 for a first violation and $10,000 for each later violation.",
  notCovered: "Hold-time and hospital provisions of the bill are not checked by this tool.",
  notLegalAdvice: "Observational check of one transcript. Not legal advice.",
};

const AUTOMATED_LABELS = ["AI_DISCLOSED", "AUTOMATION_LIKELY", "AI_ASSISTED_POSSIBLE", "HUMAN_HANDOFF_OBSERVED", "MIXED_OR_HYBRID"];
const IMPERSONATION_CODES = ["ANTHROPOMORPHIC_MASKING", "FAKE_HUMAN_HANDOFF", "FAKE_HUMAN_HANDOFF_CONTRADICTION"];

export function assessAb1609(result: AnalysisResult): Ab1609Assessment {
  const automated = AUTOMATED_LABELS.includes(result.label);
  const transparency = result.transparencyAudit.status;
  const duties: Ab1609Duty[] = [];

  if (!automated) {
    duties.push({
      id: "disclose_chatbot",
      status: result.label === "HUMAN_AGENT_INDICATED" ? "not_applicable" : "not_tested",
      detail: result.label === "HUMAN_AGENT_INDICATED"
        ? "The first responder looks like a person, so no chatbot disclosure is required."
        : "Not enough evidence to tell whether a chatbot answered.",
    });
  } else if (transparency === "disclosed_first_turn") {
    duties.push({ id: "disclose_chatbot", status: "met", detail: "The chatbot was disclosed by its first reply." });
  } else if (transparency === "disclosed_late") {
    duties.push({ id: "disclose_chatbot", status: "not_met", detail: "The chatbot was disclosed only after the conversation had started." });
  } else {
    duties.push({ id: "disclose_chatbot", status: "not_met", detail: "Automated replies were observed but no chatbot disclosure was found." });
  }

  const codes = result.darkPatterns.map((d) => d.code).concat(result.evidence.map((e) => e.code));
  const impersonation = codes.find((c) => IMPERSONATION_CODES.includes(c));
  duties.push(
    impersonation
      ? { id: "no_human_impersonation", status: "not_met", detail: `The chat shows signs that a bot was presented as a person (${impersonation}).` }
      : { id: "no_human_impersonation", status: automated ? "met" : "not_applicable", detail: automated ? "No sign that the bot claimed to be a person." : "No chatbot observed." }
  );

  const friction = result.handoffFriction;
  if (friction.requestCount === 0) {
    duties.push({ id: "route_to_human", status: "not_tested", detail: "The customer did not ask for a person in this chat." });
  } else if (friction.escalated) {
    duties.push({ id: "route_to_human", status: "met", detail: `The customer asked for a person ${friction.requestCount} time(s) and was transferred.` });
  } else if (!automated) {
    duties.push({ id: "route_to_human", status: "not_applicable", detail: "The customer asked for a person but was already talking to one." });
  } else {
    duties.push({ id: "route_to_human", status: "not_met", detail: `The customer asked for a person ${friction.requestCount} time(s) and no transfer was observed.` });
  }

  return { duties, automatedFirstResponder: automated, scope: AB1609_SCOPE };
}
