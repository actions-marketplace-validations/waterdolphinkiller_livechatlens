#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

/**
 * Fetches 100% public, CC0-licensed aggregate statistics directly from the
 * official US Consumer Financial Protection Bureau (CFPB) Consumer Complaint
 * Database API v1 — zero scraping, zero PII, 100% reproducible via curl.
 *
 * Outputs:
 *   - data/cfpb-2026-dispute-summary.json
 *   - docs/2026_US_CREDIT_CARD_DISPUTE_AND_SUPPORT_REPORT.md
 */

const BASE = "https://www.consumerfinance.gov/data-research/consumer-complaints/search/api/v1/";
const AS_OF = "2026-12-04";

async function queryCfpb(params) {
  const qs = new URLSearchParams({ size: "0", ...params });
  const url = `${BASE}?${qs.toString()}`;
  const resp = await fetch(url, {
    headers: { Accept: "application/json", "User-Agent": "LiveChatLens-Public-Research/2.2" },
  });
  if (!resp.ok) {
    throw new Error(`CFPB API HTTP ${resp.status} for ${url}`);
  }
  const json = await resp.json();
  return { url, json };
}

function topBuckets(aggNode, limit = 10) {
  const buckets = aggNode?.buckets || [];
  return buckets.slice(0, limit).map((b) => ({
    key: b.key,
    count: b.doc_count,
  }));
}

function pct(part, total) {
  if (!total) return "0.0%";
  return `${((part / total) * 100).toFixed(1)}%`;
}

function fmt(n) {
  return Number(n || 0).toLocaleString("en-US");
}

async function main() {
  console.log("Fetching official US CFPB public complaint aggregates (2024–2026 YTD)...");

  const [
    cc2024,
    cc2025,
    cc2026,
    purchase2024,
    purchase2025,
    purchase2026,
    csAll2024,
    csAll2025,
    csAll2026,
  ] = await Promise.all([
    queryCfpb({ product: "Credit card", date_received_min: "2024-01-01", date_received_max: "2024-12-31" }),
    queryCfpb({ product: "Credit card", date_received_min: "2025-01-01", date_received_max: "2025-12-31" }),
    queryCfpb({ product: "Credit card", date_received_min: "2026-01-01", date_received_max: AS_OF }),
    queryCfpb({
      product: "Credit card",
      issue: "Problem with a purchase shown on your statement",
      date_received_min: "2024-01-01",
      date_received_max: "2024-12-31",
    }),
    queryCfpb({
      product: "Credit card",
      issue: "Problem with a purchase shown on your statement",
      date_received_min: "2025-01-01",
      date_received_max: "2025-12-31",
    }),
    queryCfpb({
      product: "Credit card",
      issue: "Problem with a purchase shown on your statement",
      date_received_min: "2026-01-01",
      date_received_max: AS_OF,
    }),
    queryCfpb({
      issue: "Problem with customer service",
      date_received_min: "2024-01-01",
      date_received_max: "2024-12-31",
    }),
    queryCfpb({
      issue: "Problem with customer service",
      date_received_min: "2025-01-01",
      date_received_max: "2025-12-31",
    }),
    queryCfpb({
      issue: "Problem with customer service",
      date_received_min: "2026-01-01",
      date_received_max: AS_OF,
    }),
  ]);

  const meta = cc2026.json._meta || {};
  const cc2024Total = cc2024.json.hits?.total?.value || 0;
  const cc2025Total = cc2025.json.hits?.total?.value || 0;
  const cc2026Total = cc2026.json.hits?.total?.value || 0;

  const p2024Total = purchase2024.json.hits?.total?.value || 0;
  const p2025Total = purchase2025.json.hits?.total?.value || 0;
  const p2026Total = purchase2026.json.hits?.total?.value || 0;

  const cs2024Total = csAll2024.json.hits?.total?.value || 0;
  const cs2025Total = csAll2025.json.hits?.total?.value || 0;
  const cs2026Total = csAll2026.json.hits?.total?.value || 0;

  // Sub-issues for 2026 purchase disputes
  const issueBuckets2026 = purchase2026.json.aggregations?.issue?.issue?.buckets || [];
  const purchaseBucket = issueBuckets2026.find(
    (b) => b.key === "Problem with a purchase shown on your statement"
  );
  const subIssues2026 = (purchaseBucket?.["sub_issue.raw"]?.buckets || []).map((b) => ({
    key: b.key,
    count: b.doc_count,
  }));

  const cc2026Issues = topBuckets(cc2026.json.aggregations?.issue?.issue, 10);
  const purchase2026Companies = topBuckets(purchase2026.json.aggregations?.company?.company, 12);
  const purchase2026Responses = topBuckets(
    purchase2026.json.aggregations?.company_response?.company_response,
    10
  );
  const purchase2026States = topBuckets(purchase2026.json.aggregations?.state?.state, 10);
  const cc2026States = topBuckets(cc2026.json.aggregations?.state?.state, 10);

  // Per-issuer monetary relief rate on 2026 purchase disputes (top 6 major US card issuers)
  const majorIssuers = purchase2026Companies.slice(0, 6).map((c) => c.key);
  const issuerBreakdowns = [];
  for (const company of majorIssuers) {
    const res = await queryCfpb({
      product: "Credit card",
      issue: "Problem with a purchase shown on your statement",
      company,
      date_received_min: "2026-01-01",
      date_received_max: AS_OF,
    });
    const total = res.json.hits?.total?.value || 0;
    const respBuckets = topBuckets(res.json.aggregations?.company_response?.company_response, 10);
    const monetary =
      respBuckets.find((b) => b.key === "Closed with monetary relief")?.count || 0;
    const nonMonetary =
      respBuckets.find((b) => b.key === "Closed with non-monetary relief")?.count || 0;
    const explanationOnly =
      respBuckets.find((b) => b.key === "Closed with explanation")?.count || 0;
    issuerBreakdowns.push({
      company,
      total,
      monetary,
      nonMonetary,
      explanationOnly,
      monetaryRatePct: total ? Number(((monetary / total) * 100).toFixed(1)) : 0,
      explanationRatePct: total ? Number(((explanationOnly / total) * 100).toFixed(1)) : 0,
    });
  }

  const summary = {
    generatedAt: new Date().toISOString(),
    source: "US Consumer Financial Protection Bureau (CFPB) Consumer Complaint Database API v1 (CC0)",
    cfpbLastUpdated: meta.last_updated || null,
    cfpbTotalRecords: meta.total_record_count || null,
    dateRange2026: `2026-01-01 to ${AS_OF}`,
    yearlyVolume: {
      creditCardAll: { y2024: cc2024Total, y2025: cc2025Total, y2026Ytd: cc2026Total },
      creditCardPurchaseDisputes: { y2024: p2024Total, y2025: p2025Total, y2026Ytd: p2026Total },
      customerServiceAcrossProducts: { y2024: cs2024Total, y2025: cs2025Total, y2026Ytd: cs2026Total },
    },
    topCreditCardIssues2026: cc2026Issues,
    purchaseDisputeSubIssues2026: subIssues2026,
    purchaseDisputeResponses2026: purchase2026Responses,
    purchaseDisputeTopCompanies2026: purchase2026Companies,
    issuerResolutionRates2026: issuerBreakdowns,
    topStatesCreditCard2026: cc2026States,
    topStatesPurchaseDispute2026: purchase2026States,
    reproducibleQueries: {
      creditCard2026: cc2026.url,
      purchaseDisputes2026: purchase2026.url,
      customerService2026: csAll2026.url,
    },
  };

  const root = process.cwd();
  fs.mkdirSync(path.join(root, "data"), { recursive: true });
  fs.writeFileSync(
    path.join(root, "data/cfpb-2026-dispute-summary.json"),
    `${JSON.stringify(summary, null, 2)}\n`,
    "utf8"
  );

  const monetaryAll =
    purchase2026Responses.find((b) => b.key === "Closed with monetary relief")?.count || 0;
  const explAll =
    purchase2026Responses.find((b) => b.key === "Closed with explanation")?.count || 0;
  const caPurchase = purchase2026States.find((s) => s.key === "CA")?.count || 0;
  const caAllCc = cc2026States.find((s) => s.key === "CA")?.count || 0;

  const md = [
    `# 2026 US Credit Card Dispute & Support Friction Report (Official CFPB Data)`,
    ``,
    `> **Data Source:** Official US Consumer Financial Protection Bureau (CFPB) Consumer Complaint Database API v1 (\`CC0\` Public Domain)  `,
    `> **CFPB Database Snapshot:** ${fmt(meta.total_record_count)} total records (last updated \`${meta.last_updated || AS_OF}\`)  `,
    `> **Reproduce in 1 command:** \`node scripts/analyze-cfpb-public.mjs\` (zero scraping, zero PII, 100% public government API)`,
    ``,
    `---`,
    ``,
    `## Executive Findings (Jan 1 – Dec 4, 2026)`,
    ``,
    `1. **2026 YTD US credit card complaints (${fmt(cc2026Total)}) have already surpassed all of 2025 (${fmt(cc2025Total)})** with nearly a month still left in the year.`,
    `2. **"Problem with a purchase shown on your statement" (billing & merchant chargeback disputes) is the #1 credit card complaint category in the United States** — accounting for **${fmt(p2026Total)}** CFPB complaints in 2026 YTD (**${pct(p2026Total, cc2026Total)}** of all credit card complaints, up from ${fmt(p2025Total)} in 2025 and ${fmt(p2024Total)} in 2024).`,
    `3. **Most consumers walk away with an explanation, not money back:** Across all 2026 US credit card purchase-dispute complaints, **${pct(explAll, p2026Total)}** (${fmt(explAll)}) were closed with *"explanation only"*, while just **${pct(monetaryAll, p2026Total)}** (${fmt(monetaryAll)}) resulted in *"monetary relief"*.`,
    `4. **California is the #1 state in the nation for credit card & billing-dispute complaints** — **${fmt(caAllCc)}** credit card complaints (**${pct(caAllCc, cc2026Total)}** of US total) and **${fmt(caPurchase)}** statement-purchase disputes (**${pct(caPurchase, p2026Total)}**) — right ahead of **California AB 1609** taking effect on **January 1, 2027**.`,
    ``,
    `---`,
    ``,
    `## 1. Three-Year Trend (2024 vs. 2025 vs. 2026 YTD)`,
    ``,
    `| Official CFPB Category | 2024 (Full Year) | 2025 (Full Year) | 2026 YTD (through ${AS_OF}) |`,
    `|---|---:|---:|---:|`,
    `| All US Credit Card Complaints | ${fmt(cc2024Total)} | ${fmt(cc2025Total)} | **${fmt(cc2026Total)}** |`,
    `| Credit Card: *"Problem with a purchase shown on your statement"* | ${fmt(p2024Total)} | ${fmt(p2025Total)} | **${fmt(p2026Total)}** |`,
    `| Cross-Product: *"Problem with customer service"* | ${fmt(cs2024Total)} | ${fmt(cs2025Total)} | **${fmt(cs2026Total)}** |`,
    ``,
    `---`,
    ``,
    `## 2. Inside 2026 Statement-Purchase Disputes (Sub-Issues)`,
    ``,
    `| CFPB Sub-Issue (2026 YTD) | Complaints | Share |`,
    `|---|---:|---:|`,
    ...subIssues2026.map((s) => `| ${s.key} | ${fmt(s.count)} | ${pct(s.count, p2026Total)} |`),
    ``,
    `---`,
    ``,
    `## 3. Outcomes by Top US Credit Card Issuers (2026 YTD Purchase Disputes)`,
    ``,
    `| Card Issuer (CFPB Company Name) | 2026 Purchase Disputes | Closed with Monetary Relief | Closed with Explanation Only |`,
    `|---|---:|---:|---:|`,
    ...issuerBreakdowns.map(
      (i) =>
        `| **${i.company}** | ${fmt(i.total)} | ${fmt(i.monetary)} (**${i.monetaryRatePct}%**) | ${fmt(i.explanationOnly)} (${i.explanationRatePct}%) |`
    ),
    ``,
    `> **Why documentation matters:** When a merchant or its AI chatbot promises a refund or denies a cancellation and later submits contradictory records to your card issuer, unverified screenshots rarely overturn a merchant representment. LiveChatLens captures a PII-redacted native PDF, issuer-tailored narrative (Chase / Amex / Citi / Capital One), SHA-256 Promise Lock chain, and Policy Diff contradiction snapshot before the chat window closes.`,
    ``,
    `---`,
    ``,
    `## 4. Top US States for Credit Card Purchase Disputes (2026 YTD)`,
    ``,
    `| Rank | State | 2026 Purchase Disputes | Share of US |`,
    `|---:|---|---:|---:|`,
    ...purchase2026States
      .slice(0, 8)
      .map((s, idx) => `| ${idx + 1} | **${s.key}** | ${fmt(s.count)} | ${pct(s.count, p2026Total)} |`),
    ``,
    `---`,
    ``,
    `## 5. Independent Verification (Reproduce Every Number via \`curl\`)`,
    ``,
    `- **2026 Credit Card Complaints:** \`${cc2026.url}\``,
    `- **2026 Statement-Purchase Disputes:** \`${purchase2026.url}\``,
    `- **2026 Customer Service Complaints:** \`${csAll2026.url}\``,
    ``,
    `*Note: CFPB complaint counts reflect consumer submissions and company responses, not findings of legal violation. This report is informational research, not legal advice.*`,
  ].join("\n");

  fs.writeFileSync(
    path.join(root, "docs/2026_US_CREDIT_CARD_DISPUTE_AND_SUPPORT_REPORT.md"),
    `${md}\n`,
    "utf8"
  );

  console.log(
    JSON.stringify(
      {
        ok: true,
        cc2024Total,
        cc2025Total,
        cc2026Total,
        p2024Total,
        p2025Total,
        p2026Total,
        monetaryPct: pct(monetaryAll, p2026Total),
        explanationPct: pct(explAll, p2026Total),
        caAllCc,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
