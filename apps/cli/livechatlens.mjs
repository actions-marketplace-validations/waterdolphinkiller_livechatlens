#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  analyzeConversation,
  assessAb1609,
  buildCopilotReport,
  buildDisputeEvidencePdf,
  buildFollowUpDeadlines,
  buildRegulatoryComplaintPacket,
  buildSealedEvidenceZip,
  buildSessionDigest,
  buildSupportWrapped,
  buildTransparencyIndexEntry,
  formatDisputeEvidenceHtml,
  formatSanitizedReceiptMarkdown,
  parseTranscriptText,
  renderSupportWrappedSvg,
  verifyEvidenceReceipt,
} from "../../packages/core/dist/index.mjs";

function printHelp() {
  console.log(`LiveChatLens CLI v2.2.0-US — Local-First Live-Chat AI Copilot, CA AB 1609 & Chargeback Evidence Auditor

Usage:
  node apps/cli/livechatlens.mjs <transcript.txt|session.json> [options]
  node apps/cli/livechatlens.mjs copilot <transcript.txt|session.json> [copilot options]
  node apps/cli/livechatlens.mjs wrapped <digests.json|transcript1.txt ...> [--year 2026] [--format json|svg] [--out card.svg]
  node apps/cli/livechatlens.mjs index-entry <transcript.txt|session.json> [--merchant domain.com]
  node apps/cli/livechatlens.mjs verify <receipt.json>
  node apps/cli/livechatlens.mjs ab1609 <transcript.txt|session.json> [gate options]

Options:
  --format <json|markdown|html|pdf|zip|regulatory>  Output format (default: json)
  --issuer <generic|chase|amex|citi|capital_one>    US card issuer template (default: generic)
  --policy <policy.txt>                             Compare chat against a local merchant policy snapshot & seal in ZIP
  --out <path>                                      Write report, PDF, SVG, or sealed ZIP to file
  --fail-on-dark-patterns                           Exit with code 2 if any dark pattern is detected
  --fail-on-late-disclosure                         Exit with code 2 if AI is disclosed late or undisclosed
  --fail-on-store-credit-trap                       Exit with code 2 if store_credit_only or policy_exception is flagged
  --fail-on-commitment                              Exit with code 2 if any high-stakes commitment is flagged

copilot options:
  --policy <policy.txt>                             Local policy text file to diff against chat claims
  --hourly-rate <usd>                               Consumer hourly rate for Time-is-Money meter (default: 35)
  --no-store-credit                                 Enable Mandate Guard: forbid store credit / vouchers
  --no-fees                                         Enable Mandate Guard: forbid extra restocking/cancel fees
  --fail-on-agent-injection                         Exit with code 2 if prompt-injection targeting consumer AI is detected
  --fail-on-policy-conflict                         Exit with code 2 if chat contradicts captured policy snapshot

ab1609 gate options (also --fail-on-dark-patterns, --fail-on-late-disclosure, --fail-on-store-credit-trap):
  --fail-on-no-human-route                          Exit with code 2 if the customer asked for a person and was not transferred
  --fail-on-impersonation                           Exit with code 2 if a bot appears to present itself as a person

AB 1609 scope (as reported): businesses with over $500M gross annual revenue selling to California
consumers; enforced by public prosecutors only, no private right of action. Not legal advice.
  --help                                            Show this help message
`);
}

function loadSession(inputPath) {
  const raw = fs.readFileSync(inputPath, "utf8");
  return inputPath.toLowerCase().endsWith(".json")
    ? JSON.parse(raw)
    : parseTranscriptText(raw, {
        sessionId: `cli-${path.basename(inputPath, path.extname(inputPath))}`,
      });
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

// Subcommand 1: verify <receipt.json>
if (args[0] === "verify") {
  const receiptPath = args[1];
  if (!receiptPath || !fs.existsSync(receiptPath)) {
    console.error(`Error: Receipt JSON file not found: ${receiptPath || "(none)"}`);
    process.exit(1);
  }
  const doc = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
  const vRes = verifyEvidenceReceipt(doc);
  console.log(JSON.stringify(vRes, null, 2));
  process.exit(vRes.status === "VALID" ? 0 : 2);
}

// Subcommand 2: ab1609 <input> (California AB 1609 / SB 1001 B2B CI Compliance Gate)
if (args[0] === "ab1609") {
  const inputPath = args[1];
  if (!inputPath || !fs.existsSync(inputPath)) {
    console.error(`Error: Input file not found: ${inputPath || "(none)"}`);
    process.exit(1);
  }
  const failDark = args.includes("--fail-on-dark-patterns") || args.includes("--fail-on-dark-pattern");
  const failLate = args.includes("--fail-on-late-disclosure");
  const failTrap = args.includes("--fail-on-store-credit-trap");
  const failRoute = args.includes("--fail-on-no-human-route");
  const failImpersonation = args.includes("--fail-on-impersonation");
  const session = loadSession(inputPath);
  const result = analyzeConversation(session, { generatedAt: Date.now() });
  const ab1609 = assessAb1609(result);
  const duty = (id) => ab1609.duties.find((d) => d.id === id);
  const violations = [];

  if (failDark && result.darkPatterns.length > 0) {
    violations.push(`darkPatterns=${result.darkPatterns.map((d) => d.code).join(",")}`);
  }
  if (
    failLate &&
    (result.transparencyAudit.status === "disclosed_late" ||
      result.transparencyAudit.status === "not_disclosed")
  ) {
    violations.push(`transparency=${result.transparencyAudit.status}`);
  }
  if (
    failTrap &&
    result.commitments.some(
      (c) => c.qualifier === "store_credit_only" || c.category === "policy_exception"
    )
  ) {
    violations.push("store_credit_or_policy_exception_trap");
  }
  if (failRoute && duty("route_to_human").status === "not_met") {
    violations.push("route_to_human=not_met");
  }
  if (failImpersonation && duty("no_human_impersonation").status === "not_met") {
    violations.push("no_human_impersonation=not_met");
  }

  const gateReport = {
    gate: "LiveChatLens CA AB 1609 / US Chatbot Compliance Gate (v2.0.0-US)",
    input: inputPath,
    status: violations.length === 0 ? "PASS" : "FAIL",
    verdict: result.label,
    transparencyStatus: result.transparencyAudit.status,
    handoffFrictionDetected: result.handoffFriction.detected,
    darkPatterns: result.darkPatterns.map((d) => d.code),
    commitments: result.commitments.map((c) => `${c.category}:${c.qualifier}`),
    violations,
    ab1609Duties: ab1609.duties,
    ab1609Scope: ab1609.scope,
    receiptSha256: result.receipt.sha256,
  };
  console.log(JSON.stringify(gateReport, null, 2));
  process.exit(violations.length === 0 ? 0 : 2);
}

// Subcommand 2b: copilot <input> (v2.2 Consumer Copilot Audit)
if (args[0] === "copilot") {
  const inputPath = args[1];
  if (!inputPath || !fs.existsSync(inputPath)) {
    console.error(`Error: Input file not found: ${inputPath || "(none)"}`);
    process.exit(1);
  }
  let policyFile = "";
  let hourlyRate = 35;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--policy" && args[i + 1]) policyFile = args[++i];
    else if (args[i] === "--hourly-rate" && args[i + 1]) hourlyRate = Number(args[++i]) || 35;
  }
  const policySnapshot =
    policyFile && fs.existsSync(policyFile)
      ? {
          url: `file://${path.basename(policyFile)}`,
          capturedAt: Date.now(),
          text: fs.readFileSync(policyFile, "utf8"),
        }
      : undefined;
  const mandate = {
    noStoreCredit: args.includes("--no-store-credit"),
    refundToOriginalPayment: args.includes("--no-store-credit"),
    noFees: args.includes("--no-fees"),
  };
  const session = loadSession(inputPath);
  const result = analyzeConversation(session, { generatedAt: Date.now() });
  const copilot = buildCopilotReport(session, result, {
    hourlyRateUsd: hourlyRate,
    mandate,
    policySnapshot,
  });
  const deadlines = buildFollowUpDeadlines(session, result);
  console.log(JSON.stringify({ copilot, deadlines, receiptSha256: result.receipt.sha256 }, null, 2));

  const failInj = args.includes("--fail-on-agent-injection") && copilot.agentInjection.detected;
  const failPolicy =
    args.includes("--fail-on-policy-conflict") && (copilot.policy?.conflicts.length ?? 0) > 0;
  process.exit(failInj || failPolicy ? 2 : 0);
}

// Subcommand 2c: wrapped <inputs...> (Support Chat Wrapped 2026 JSON or SVG card)
if (args[0] === "wrapped") {
  let year = 2026;
  let format = "json";
  let outPath = "";
  let hourlyRate = 35;
  const inputs = [];
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === "--year" && args[i + 1]) year = Number(args[++i]) || 2026;
    else if (a === "--format" && args[i + 1]) format = args[++i];
    else if (a === "--out" && args[i + 1]) outPath = args[++i];
    else if (a === "--hourly-rate" && args[i + 1]) hourlyRate = Number(args[++i]) || 35;
    else if (!a.startsWith("-")) inputs.push(a);
  }
  const digests = [];
  for (const inp of inputs) {
    if (!fs.existsSync(inp)) continue;
    if (inp.toLowerCase().endsWith(".json")) {
      const parsed = JSON.parse(fs.readFileSync(inp, "utf8"));
      if (Array.isArray(parsed)) {
        digests.push(...parsed);
      } else if (parsed && parsed.digestVersion) {
        digests.push(parsed);
      } else if (parsed && parsed.turns) {
        const res = analyzeConversation(parsed, { generatedAt: Date.now() });
        digests.push(buildSessionDigest(parsed, res));
      }
    } else {
      const stat = fs.statSync(inp);
      const sess = parseTranscriptText(fs.readFileSync(inp, "utf8"), {
        sessionId: `cli-${path.basename(inp, path.extname(inp))}`,
        startedAt: Math.floor(stat.mtimeMs),
      });
      const res = analyzeConversation(sess, { generatedAt: Date.now() });
      digests.push(buildSessionDigest(sess, res));
    }
  }
  const wrapped = buildSupportWrapped(digests, year, hourlyRate);
  const rendered = format === "svg" ? renderSupportWrappedSvg(wrapped) : JSON.stringify(wrapped, null, 2);
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, rendered, "utf8");
    console.log(`Wrote Support Wrapped ${year} (${format}) to ${outPath}`);
  } else {
    console.log(rendered);
  }
  process.exit(0);
}

// Subcommand 2d: index-entry <input> (Zero-transcript AB 1609 Transparency Index JSON)
if (args[0] === "index-entry") {
  const inputPath = args[1];
  if (!inputPath || !fs.existsSync(inputPath)) {
    console.error(`Error: Input file not found: ${inputPath || "(none)"}`);
    process.exit(1);
  }
  let merchant;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--merchant" && args[i + 1]) merchant = args[++i];
  }
  const session = loadSession(inputPath);
  const result = analyzeConversation(session, { generatedAt: Date.now() });
  console.log(JSON.stringify(buildTransparencyIndexEntry(session, result, merchant), null, 2));
  process.exit(0);
}

let inputPath = "";
let format = "json";
let issuer = "generic";
let outPath = "";
let policyPath = "";
let failOnDarkPattern = false;
let failOnLateDisclosure = false;
let failOnCommitment = false;

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--format" && args[i + 1]) {
    format = args[++i];
  } else if (arg === "--issuer" && args[i + 1]) {
    issuer = args[++i];
  } else if (arg === "--policy" && args[i + 1]) {
    policyPath = args[++i];
  } else if (arg === "--out" && args[i + 1]) {
    outPath = args[++i];
  } else if (arg === "--fail-on-dark-pattern" || arg === "--fail-on-dark-patterns") {
    failOnDarkPattern = true;
  } else if (arg === "--fail-on-late-disclosure") {
    failOnLateDisclosure = true;
  } else if (arg === "--fail-on-commitment") {
    failOnCommitment = true;
  } else if (!arg.startsWith("-")) {
    inputPath = arg;
  }
}

if (!inputPath || !fs.existsSync(inputPath)) {
  console.error(`Error: Input file not found: ${inputPath || "(none)"}`);
  process.exit(1);
}

const session = loadSession(inputPath);
const result = analyzeConversation(session, { generatedAt: Date.now() });
const policySnapshot =
  policyPath && fs.existsSync(policyPath)
    ? {
        url: `file://${path.basename(policyPath)}`,
        capturedAt: Date.now(),
        text: fs.readFileSync(policyPath, "utf8"),
      }
    : undefined;
const copilotReport = buildCopilotReport(session, result, { policySnapshot });

if (format === "zip") {
  const zipTarget = outPath || `livechatlens-sealed-${result.receipt.sessionId}.zip`;
  const zipBytes = buildSealedEvidenceZip(result, {
    issuer,
    copilotReport,
    policySnapshot,
  });
  fs.mkdirSync(path.dirname(path.resolve(zipTarget)), { recursive: true });
  fs.writeFileSync(zipTarget, zipBytes);
  console.log(`Wrote Sealed Evidence ZIP to ${zipTarget} (${zipBytes.length} bytes, SHA-256: ${result.receipt.sha256})`);
} else if (format === "pdf") {
  const pdfTarget = outPath || `livechatlens-chargeback-${result.receipt.sessionId}.pdf`;
  const pdfBytes = buildDisputeEvidencePdf(result, { issuer });
  fs.mkdirSync(path.dirname(path.resolve(pdfTarget)), { recursive: true });
  fs.writeFileSync(pdfTarget, pdfBytes);
  console.log(`Wrote Bank-Ready PDF to ${pdfTarget} (${pdfBytes.length} bytes, SHA-256: ${result.receipt.sha256})`);
} else {
  let rendered;
  if (format === "markdown" || format === "md") {
    rendered = formatSanitizedReceiptMarkdown(result);
  } else if (format === "html") {
    rendered = formatDisputeEvidenceHtml(result, { issuer });
  } else if (format === "regulatory") {
    rendered = JSON.stringify(buildRegulatoryComplaintPacket(result), null, 2);
  } else {
    rendered = JSON.stringify(result, null, 2);
  }

  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, rendered, "utf8");
    console.log(`Wrote ${format} report to ${outPath} (SHA-256: ${result.receipt.sha256})`);
  } else {
    console.log(rendered);
  }
}

const violations = [];
if (failOnDarkPattern && result.darkPatterns.length > 0) {
  violations.push(`darkPatterns=${result.darkPatterns.map((d) => d.code).join(",")}`);
}
if (
  failOnLateDisclosure &&
  (result.transparencyAudit.status === "disclosed_late" ||
    result.transparencyAudit.status === "not_disclosed")
) {
  violations.push(`transparency=${result.transparencyAudit.status}`);
}
if (failOnCommitment && result.commitments.length > 0) {
  violations.push(`commitments=${result.commitments.map((c) => c.category).join(",")}`);
}

if (violations.length > 0) {
  console.error(`LiveChatLens CI Gate FAILED: ${violations.join(" | ")}`);
  process.exit(2);
}
