#!/usr/bin/env node
/**
 * LiveChatLens public accuracy evaluation.
 *
 *   node scripts/eval-accuracy.mjs                        # print the scorecard (JSON)
 *   node scripts/eval-accuracy.mjs --markdown docs/ACCURACY.md --json eval/results.json
 *   node scripts/eval-accuracy.mjs --check eval/baseline.json   # exit 1 if any metric drops below the baseline
 *   node scripts/eval-accuracy.mjs --data my-labelled-chats.json # score your own labelled set
 *
 * Every case is a labelled transcript. "truth" is who really answered; the tool's verdict is
 * mapped onto the same four classes, and INCONCLUSIVE counts as an abstention, not a class.
 */
import fs from "node:fs";
import path from "node:path";
import { analyzeConversation, assessAb1609, parseTranscriptText } from "../packages/core/dist/index.mjs";

const CLASSES = ["ai_disclosed", "bot_undisclosed", "human", "handoff"];
const VERDICT_TO_CLASS = {
  AI_DISCLOSED: "ai_disclosed",
  AUTOMATION_LIKELY: "bot_undisclosed",
  AI_ASSISTED_POSSIBLE: "bot_undisclosed",
  HUMAN_AGENT_INDICATED: "human",
  HUMAN_HANDOFF_OBSERVED: "handoff",
  MIXED_OR_HYBRID: "handoff",
  INCONCLUSIVE: "abstain",
};
const BOT_CLASSES = new Set(["ai_disclosed", "bot_undisclosed"]);
// Disclosure label -> expected outcome of the ab1609 "disclose_chatbot" duty
const DISCLOSURE_TO_DUTY = { first_turn: "met", late: "not_met", none: "not_met", "n/a": "not_applicable" };

function argValue(name, fallback) {
  const i = process.argv.indexOf(name);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const pct = (num, den) => (den ? Math.round((1000 * num) / den) / 10 : null);

export function evaluate(dataset) {
  const rows = [];
  for (const c of dataset.cases) {
    const session = parseTranscriptText(c.transcript.join("\n"), { sessionId: c.id, startedAt: 1764200000000 });
    const result = analyzeConversation(session, { generatedAt: 1764200000000 + 3600000 });
    const ab = assessAb1609(result);
    const duty = (id) => ab.duties.find((d) => d.id === id)?.status;
    const predicted = VERDICT_TO_CLASS[result.label] ?? "abstain";
    const asked = result.handoffFriction.requestCount > 0;
    rows.push({
      id: c.id,
      truth: c.truth,
      verdict: result.label,
      predicted,
      correct: predicted === c.truth,
      disclosure: { truth: DISCLOSURE_TO_DUTY[c.ab1609?.disclosure], tool: duty("disclose_chatbot") },
      humanRequested: { truth: c.ab1609?.human_requested, tool: asked },
      humanRoute: { truth: c.ab1609?.human_route, tool: !asked ? "n/a" : duty("route_to_human") === "met" ? "given" : duty("route_to_human") === "not_met" ? "refused" : "n/a" },
      impersonation: { truth: c.ab1609?.impersonation, tool: duty("no_human_impersonation") === "not_met" },
    });
  }

  const confusion = {};
  for (const t of CLASSES) {
    confusion[t] = Object.fromEntries([...CLASSES, "abstain"].map((p) => [p, 0]));
  }
  for (const r of rows) confusion[r.truth][r.predicted] += 1;

  const perClass = {};
  for (const k of CLASSES) {
    const tp = confusion[k][k];
    const predictedK = CLASSES.reduce((s, t) => s + confusion[t][k], 0);
    const actualK = rows.filter((r) => r.truth === k).length;
    const precision = predictedK ? tp / predictedK : null;
    const recall = actualK ? tp / actualK : null;
    perClass[k] = {
      cases: actualK,
      precision: precision === null ? null : pct(tp, predictedK),
      recall: recall === null ? null : pct(tp, actualK),
      f1: precision && recall ? Math.round((2000 * precision * recall) / (precision + recall)) / 10 : 0,
    };
  }

  const answered = rows.filter((r) => r.predicted !== "abstain");
  const botsCalledHuman = rows.filter((r) => BOT_CLASSES.has(r.truth) && r.predicted === "human");
  const humansCalledBot = rows.filter((r) => r.truth === "human" && BOT_CLASSES.has(r.predicted));
  const agree = (key) => {
    const labelled = rows.filter((r) => r[key].truth !== undefined);
    return { agree: labelled.filter((r) => r[key].truth === r[key].tool).length, of: labelled.length };
  };
  const ab = {
    disclosureDuty: agree("disclosure"),
    humanRequestDetected: agree("humanRequested"),
    humanRouteOutcome: agree("humanRoute"),
    impersonation: agree("impersonation"),
  };
  for (const v of Object.values(ab)) v.pct = pct(v.agree, v.of);

  return {
    dataset: dataset.name,
    version: dataset.version,
    cases: rows.length,
    metrics: {
      accuracy: pct(rows.filter((r) => r.correct).length, rows.length),
      coverage: pct(answered.length, rows.length),
      accuracyWhenAnswering: pct(answered.filter((r) => r.correct).length, answered.length),
      macroF1: Math.round((10 * CLASSES.reduce((s, k) => s + perClass[k].f1, 0)) / CLASSES.length) / 10,
      botsCalledHumanRate: pct(botsCalledHuman.length, rows.filter((r) => BOT_CLASSES.has(r.truth)).length),
      humansCalledBotRate: pct(humansCalledBot.length, rows.filter((r) => r.truth === "human").length),
    },
    perClass,
    confusion,
    ab1609Agreement: ab,
    misses: rows.filter((r) => !r.correct).map((r) => ({ id: r.id, truth: r.truth, verdict: r.verdict })),
    dutyDisagreements: rows
      .filter((r) => ["disclosure", "humanRoute", "impersonation"].some((k) => r[k].truth !== undefined && r[k].truth !== r[k].tool))
      .map((r) => ({ id: r.id, disclosure: r.disclosure, humanRoute: r.humanRoute, impersonation: r.impersonation })),
  };
}

export function toMarkdown(s) {
  const m = s.metrics;
  const lines = [
    "# LiveChatLens accuracy",
    "",
    `Generated by \`npm run eval\` on the \`${s.dataset}\` set (v${s.version}, ${s.cases} hand-written, labelled transcripts in \`eval/\`).`,
    "Each transcript is labelled with who really answered. The tool's verdict is mapped onto the same four classes, and",
    "INCONCLUSIVE counts as an abstention (it is never counted as correct). The set is small and written by the project,",
    "so treat these numbers as a regression baseline, not a field accuracy claim. Version 1 was also used while fixing the",
    "detector gaps it exposed, so a held-out set of real, contributed chats is the next step: see",
    "[Contributing cases](#contributing-cases).",
    "",
    "## Headline",
    "",
    "| Metric | Value |",
    "|---|---|",
    `| Accuracy (abstentions count as wrong) | ${m.accuracy}% |`,
    `| Coverage (answered, not INCONCLUSIVE) | ${m.coverage}% |`,
    `| Accuracy when answering | ${m.accuracyWhenAnswering}% |`,
    `| Macro F1 | ${m.macroF1} |`,
    `| Bots called human (worst error for consumers) | ${m.botsCalledHumanRate}% |`,
    `| Humans called bot (worst error for agents) | ${m.humansCalledBotRate}% |`,
    "",
    "## Per class",
    "",
    "| Truth | Cases | Precision | Recall | F1 |",
    "|---|---|---|---|---|",
    ...Object.entries(s.perClass).map(([k, v]) => `| ${k} | ${v.cases} | ${v.precision ?? "–"}% | ${v.recall ?? "–"}% | ${v.f1} |`),
    "",
    "## Confusion matrix (rows = truth, columns = tool)",
    "",
    `| truth \\ tool | ${[...CLASSES, "abstain"].join(" | ")} |`,
    `|---|${[...CLASSES, "abstain"].map(() => "---").join("|")}|`,
    ...CLASSES.map((t) => `| ${t} | ${[...CLASSES, "abstain"].map((p) => s.confusion[t][p]).join(" | ")} |`),
    "",
    "## California AB 1609 duty checks",
    "",
    "How often the `ab1609` gate agrees with the human label for each duty.",
    "",
    "| Check | Agreement |",
    "|---|---|",
    ...Object.entries(s.ab1609Agreement).map(([k, v]) => `| ${k} | ${v.agree}/${v.of} (${v.pct}%) |`),
    "",
    "## Misses",
    "",
    s.misses.length ? "| Case | Truth | Verdict |\n|---|---|---|\n" + s.misses.map((x) => `| ${x.id} | ${x.truth} | ${x.verdict} |`).join("\n") : "None.",
    "",
    "## Contributing cases",
    "",
    "Add a case to `eval/livechatlens-eval-v1.json` (or score your own file with `--data`). Remove names, emails, order",
    "numbers and anything else personal first. Each case needs `id`, `truth` (`ai_disclosed`, `bot_undisclosed`, `human`,",
    "`handoff`), the `ab1609` labels, and the `transcript` lines in `[hh:mm:ss] Speaker: text` form. Label what really",
    "happened, not what the tool says. After the change, run `npm run eval -- --markdown docs/ACCURACY.md --json eval/results.json`",
    "and update `eval/baseline.json` only when a score goes up.",
    "",
  ];
  return lines.join("\n");
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
if (isMain) {
  const dataPath = argValue("--data", "eval/livechatlens-eval-v1.json");
  const scorecard = evaluate(JSON.parse(fs.readFileSync(dataPath, "utf8")));
  const mdOut = argValue("--markdown");
  const jsonOut = argValue("--json");
  if (mdOut) fs.writeFileSync(mdOut, toMarkdown(scorecard), "utf8");
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(scorecard, null, 2) + "\n", "utf8");
  console.log(JSON.stringify({ dataset: scorecard.dataset, cases: scorecard.cases, metrics: scorecard.metrics, ab1609Agreement: scorecard.ab1609Agreement, misses: scorecard.misses }, null, 2));

  const checkPath = argValue("--check");
  if (checkPath) {
    const base = JSON.parse(fs.readFileSync(checkPath, "utf8"));
    const failures = [];
    for (const [k, floor] of Object.entries(base.min || {})) {
      if ((scorecard.metrics[k] ?? -1) < floor) failures.push(`${k} ${scorecard.metrics[k]} < baseline ${floor}`);
    }
    for (const [k, ceil] of Object.entries(base.max || {})) {
      if ((scorecard.metrics[k] ?? Infinity) > ceil) failures.push(`${k} ${scorecard.metrics[k]} > baseline ${ceil}`);
    }
    if (failures.length) {
      console.error("Accuracy regression:\n  " + failures.join("\n  "));
      process.exit(1);
    }
    console.error("Accuracy at or above baseline.");
  }
}
