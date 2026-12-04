#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

/**
 * Validates data/ab1609-index-2027.json (strictly rejecting raw text / PII fields
 * or invalid SHA-256 digests) and generates docs/AB1609_TRANSPARENCY_INDEX_2027.md.
 */

const root = process.cwd();
const dataPath = path.join(root, "data/ab1609-index-2027.json");
const outPath = path.join(root, "docs/AB1609_TRANSPARENCY_INDEX_2027.md");

const ALLOWED_KEYS = new Set([
  "merchant",
  "sector",
  "auditedOn",
  "platformId",
  "verdict",
  "transparencyStatus",
  "disclosedFirstTurn",
  "handoffRequests",
  "routedToHuman",
  "darkPatternCodes",
  "receiptSha256",
]);

const VALID_VERDICTS = new Set([
  "AI_DISCLOSED",
  "AUTOMATION_LIKELY",
  "AI_ASSISTED_POSSIBLE",
  "HUMAN_HANDOFF_OBSERVED",
  "HUMAN_AGENT_INDICATED",
  "MIXED_OR_HYBRID",
  "INCONCLUSIVE",
]);

const VALID_TRANSPARENCY = new Set([
  "disclosed_first_turn",
  "disclosed_late",
  "not_disclosed",
  "not_applicable",
]);

const raw = JSON.parse(fs.readFileSync(dataPath, "utf8"));
if (!Array.isArray(raw.entries)) {
  throw new Error("data/ab1609-index-2027.json must contain an entries array.");
}

const entries = raw.entries;
for (let i = 0; i < entries.length; i++) {
  const e = entries[i];
  for (const key of Object.keys(e)) {
    if (!ALLOWED_KEYS.has(key)) {
      throw new Error(`Entry #${i} contains disallowed field "${key}" (zero-transcript policy).`);
    }
  }
  if (typeof e.merchant !== "string" || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(e.merchant)) {
    throw new Error(`Entry #${i} has invalid merchant hostname: ${e.merchant}`);
  }
  if (!VALID_VERDICTS.has(e.verdict)) {
    throw new Error(`Entry #${i} has invalid verdict: ${e.verdict}`);
  }
  if (!VALID_TRANSPARENCY.has(e.transparencyStatus)) {
    throw new Error(`Entry #${i} has invalid transparencyStatus: ${e.transparencyStatus}`);
  }
  if (typeof e.receiptSha256 !== "string" || !/^[0-9a-f]{64}$/.test(e.receiptSha256)) {
    throw new Error(`Entry #${i} must include a 64-char hex receiptSha256.`);
  }
  if (!Array.isArray(e.darkPatternCodes)) {
    throw new Error(`Entry #${i} darkPatternCodes must be an array.`);
  }
}

const total = entries.length;
const firstTurnCount = entries.filter((e) => e.disclosedFirstTurn).length;
const routedCount = entries.filter((e) => e.routedToHuman).length;
const withDarkPatterns = entries.filter((e) => e.darkPatternCodes.length > 0).length;
const pct = (n) => (total === 0 ? "—" : `${Math.round((n / total) * 1000) / 10}%`);

const sorted = [...entries].sort((a, b) => {
  if (a.disclosedFirstTurn !== b.disclosedFirstTurn) return a.disclosedFirstTurn ? -1 : 1;
  if (a.routedToHuman !== b.routedToHuman) return a.routedToHuman ? -1 : 1;
  return a.merchant.localeCompare(b.merchant);
});

const lines = [
  `# ${raw.title}`,
  ``,
  `> **Effective Date:** ${raw.effectiveDate} · **Audited Sites:** ${total} · **Protocol:** [AB1609_TRANSPARENCY_INDEX_PROTOCOL.md](./AB1609_TRANSPARENCY_INDEX_PROTOCOL.md)`,
  `> *Observational UI/UX dataset only — zero raw chat transcripts, zero PII, not legal advice.*`,
  ``,
  `## Aggregate Snapshot`,
  ``,
  `| Metric | Result |`,
  `|---|---|`,
  `| Audited US Merchants | **${total}** |`,
  `| Turn-1 AI Disclosure Rate | **${pct(firstTurnCount)}** (${firstTurnCount}/${total}) |`,
  `| Routed to Human on Request | **${pct(routedCount)}** (${routedCount}/${total}) |`,
  `| Sites with Flagged Dark Patterns | **${pct(withDarkPatterns)}** (${withDarkPatterns}/${total}) |`,
  ``,
  `## Leaderboard`,
  ``,
];

if (sorted.length === 0) {
  lines.push(
    `_No audited entries committed yet. Follow [AB1609_TRANSPARENCY_INDEX_PROTOCOL.md](./AB1609_TRANSPARENCY_INDEX_PROTOCOL.md) to submit the first verified US merchant audits via Pull Request._`
  );
} else {
  lines.push(
    `| Merchant | Sector | Audited On | Platform | Disclosure | Human Route | Dark Patterns | Receipt SHA-256 |`,
    `|---|---|---|---|---|---|---|---|`
  );
  for (const e of sorted) {
    lines.push(
      `| \`${e.merchant}\` | ${e.sector || "—"} | ${e.auditedOn || "—"} | \`${e.platformId}\` | \`${e.transparencyStatus}\` | ${e.routedToHuman ? "Yes" : "No"} (${e.handoffRequests} req) | ${e.darkPatternCodes.join(", ") || "None"} | \`${e.receiptSha256.slice(0, 12)}…\` |`
    );
  }
}

fs.writeFileSync(outPath, `${lines.join("\n")}\n`, "utf8");
console.log(`Validated ${total} AB 1609 index entries and wrote docs/AB1609_TRANSPARENCY_INDEX_2027.md`);
