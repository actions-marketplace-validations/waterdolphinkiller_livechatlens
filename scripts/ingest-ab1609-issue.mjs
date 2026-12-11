#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

/**
 * Parses a GitHub Issue body created from .github/ISSUE_TEMPLATE/ab1609-audit.yml,
 * strictly validates the zero-PII JSON entry, upserts it into data/ab1609-index-2027.json,
 * and rebuilds docs/AB1609_TRANSPARENCY_INDEX_2027.md.
 *
 * Usage:
 *   node scripts/ingest-ab1609-issue.mjs --body-file issue.md [--dry-run]
 *   ISSUE_BODY="..." node scripts/ingest-ab1609-issue.mjs
 */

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

function extractSection(markdown, heading) {
  const escaped = heading.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`###\\s+${escaped}\\s*\\r?\\n([\\s\\S]*?)(?=\\r?\\n###\\s+|$)`, "i");
  const m = re.exec(markdown);
  return m ? m[1].trim() : "";
}

function extractJsonBlock(text) {
  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(text);
  const candidate = fenced ? fenced[1].trim() : text.trim();
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) {
    throw new Error("Could not find a JSON object in the issue body.");
  }
  return JSON.parse(candidate.slice(start, end + 1));
}

function validateAndNormalize(entry, sectorFromForm, dateFromForm) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    throw new Error("Index entry must be a JSON object.");
  }
  const merged = {
    merchant: String(entry.merchant || "").toLowerCase().replace(/^www\./, "").trim(),
    sector: String(entry.sector || sectorFromForm || "Other").trim().slice(0, 60),
    auditedOn: String(entry.auditedOn || dateFromForm || new Date().toISOString().slice(0, 10)).trim(),
    platformId: String(entry.platformId || "unknown_web").trim().slice(0, 48),
    verdict: String(entry.verdict || "").trim(),
    transparencyStatus: String(entry.transparencyStatus || "").trim(),
    disclosedFirstTurn: Boolean(entry.disclosedFirstTurn),
    handoffRequests: Math.max(0, Math.min(50, Math.floor(Number(entry.handoffRequests || 0)))),
    routedToHuman: Boolean(entry.routedToHuman),
    darkPatternCodes: Array.isArray(entry.darkPatternCodes)
      ? Array.from(new Set(entry.darkPatternCodes.map((c) => String(c).trim()).filter(Boolean)))
      : [],
    receiptSha256: String(entry.receiptSha256 || "").toLowerCase().trim(),
  };

  // Reject any unexpected keys in raw submitted JSON (strict zero-transcript / zero-PII gate)
  for (const k of Object.keys(entry)) {
    if (!ALLOWED_KEYS.has(k)) {
      throw new Error(`Disallowed field "${k}" rejected by zero-transcript policy.`);
    }
  }
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(merged.merchant)) {
    throw new Error(`Invalid merchant hostname "${merged.merchant}". Use domain only (e.g. example.com).`);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(merged.auditedOn)) {
    throw new Error(`Invalid audit date "${merged.auditedOn}". Expected YYYY-MM-DD.`);
  }
  if (!VALID_VERDICTS.has(merged.verdict)) {
    throw new Error(`Invalid verdict "${merged.verdict}".`);
  }
  if (!VALID_TRANSPARENCY.has(merged.transparencyStatus)) {
    throw new Error(`Invalid transparencyStatus "${merged.transparencyStatus}".`);
  }
  if (!/^[0-9a-f]{64}$/.test(merged.receiptSha256)) {
    throw new Error("receiptSha256 must be a valid 64-character lowercase hex SHA-256 digest.");
  }

  return merged;
}

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
let body = process.env.ISSUE_BODY || "";
const bfIdx = args.indexOf("--body-file");
if (bfIdx !== -1 && args[bfIdx + 1]) {
  body = fs.readFileSync(args[bfIdx + 1], "utf8");
}
if (!body.trim()) {
  console.error("Error: Provide issue body via ISSUE_BODY env var or --body-file <path>.");
  process.exit(1);
}

const sector = extractSection(body, "Merchant Sector");
const auditedOn = extractSection(body, "Audit Date (YYYY-MM-DD)");
const jsonSection = extractSection(body, "LiveChatLens Index Entry JSON") || body;
const parsed = extractJsonBlock(jsonSection);
const normalized = validateAndNormalize(parsed, sector, auditedOn);

if (dryRun) {
  console.log(JSON.stringify({ valid: true, entry: normalized }, null, 2));
  process.exit(0);
}

const root = process.cwd();
const dataPath = path.join(root, "data/ab1609-index-2027.json");
const indexDoc = JSON.parse(fs.readFileSync(dataPath, "utf8"));
if (!Array.isArray(indexDoc.entries)) indexDoc.entries = [];

const existingIdx = indexDoc.entries.findIndex(
  (e) => e.merchant === normalized.merchant && e.auditedOn === normalized.auditedOn
);
if (existingIdx >= 0) {
  indexDoc.entries[existingIdx] = normalized;
} else {
  indexDoc.entries.push(normalized);
}

fs.writeFileSync(dataPath, `${JSON.stringify(indexDoc, null, 2)}\n`, "utf8");
execFileSync(process.execPath, [path.join(root, "scripts/build-transparency-index.mjs")], {
  stdio: "inherit",
});
console.log(JSON.stringify({ ingested: true, entry: normalized }, null, 2));
