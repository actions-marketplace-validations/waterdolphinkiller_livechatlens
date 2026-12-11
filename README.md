# LiveChatLens — Local-First US Live-Chat AI Copilot, Policy Diff & Chargeback Evidence Pack

![LiveChatLens Demo](docs/media/livechatlens-demo.gif)

> **100% Local-First · Zero Cloud Uploads · Read-Only Chrome MV3 + CLI + GitHub Action · Apache-2.0 · 0% Human False-Positive Rate**  
> **Live Playground:** [livechatlens.pages.dev](https://livechatlens.pages.dev) · **Full-HD Showcase:** [`docs/media/livechatlens-demo.mp4`](docs/media/livechatlens-demo.mp4)

---

## Why LiveChatLens Exists

You spend 40 minutes in a customer-support chat. "Sarah" promises a full refund on your canceled flight or duplicate subscription charge. Ten days later, the charge is still on your credit card statement.

When you go back to check, the chat window is gone, the merchant insists "Sarah" was an automated bot with no authority to approve exceptions, and the fine print quietly turned your "full refund" into non-cash store credit. Meanwhile, your credit card issuer asks for dated, verifiable proof before your 60-day Fair Credit Billing Act (FCBA) window closes.

And in late 2026, a second problem arrived: **both sides now use AI agents.** Merchants run autonomous support bots (Intercom Fin, Salesforce Agentforce, Sierra, Ada), while consumers increasingly let AI assistants handle support chats — opening the door to hidden prompt injections and agents accidentally accepting store-credit vouchers or restocking fees.

**LiveChatLens levels the playing field — 100% locally on your own machine.**  
No cloud server. No account. No browser extension silently harvesting your private chats.

> **Epistemic Discipline:** LiveChatLens never pretends that writing style proves someone is AI or human. Every verdict traces directly to observable UI disclosures, DOM attributes, WCAG contrast, or conversation structure — and explicitly abstains as `INCONCLUSIVE` rather than accusing a human support agent (**0% Human False-Positive Rate** across benchmarks, red-team suites, and fuzzing).

---

## What It Does (v2.2.0-US)

### 1. Real-Time Consumer Copilot (While You're Still in the Chat)
- **Exit Guard ("Before You Close"):** Detects chat-closing signals (survey widgets, disabled inputs, *"Is there anything else I can help you with?"*) and warns you if you still lack a **case/ticket ID**, **written email confirmation**, **human supervisor approval**, or **refund timeline** — with one-click, read-only copy prompts.
- **Promise Locks (SHA-256 Hash Chain):** Pins the moment each refund, cancellation, or fee-waiver promise appears and seals it into an append-only SHA-256 hash chain (`promise-locks.json`) with built-in tamper verification.
- **Policy Diff (Policy Time Machine):** Captures and hashes the merchant's official Returns/Refund Policy tab, then flags direct contradictions between what the live-chat bot claimed and what the policy actually says (e.g., *"store credit only"* vs. *"30-day full refund to original payment method"*).
- **Consumer-Agent Era Guards (Prompt Injection + Red Lines):**
  - **Prompt-Injection Guard:** Flags visible or hidden DOM instructions (`opacity: 0`, `0px`, `display: none`, raw LLM tokens like `<|im_start|>`) aimed at hijacking a consumer's AI assistant.
  - **Mandate Guard:** Enforces your personal red lines (*No store credit*, *Original payment only*, *No extra fees*, *No new subscription*) and raises a red alert if a visitor or their AI agent appears to accept a forbidden offer.
- **Human Escape Route Map:** Platform-specific, community-extensible escalation playbooks (Intercom, Zendesk, Agentforce, Ada, Sierra, Gorgias) that skip phrases you already tried and suggest the next untried escalation line.

### 2. US AI Transparency & Dark-Pattern Audit
- Tracks **Turn-1 vs. late vs. undisclosed** AI notices relevant to **California SB 1001**, **California AB 1609** (effective January 1, 2027), **Utah Code § 13-77-103**, **Maine LD 1727**, and **FTC Act § 5** context.
- Audits **WCAG 2.1 AA alpha-composited contrast (`< 4.5:1`)**, `0px` / ancestor-opacity obscured banners, buried Terms of Service footnotes, repeated human-escalation loops, and fake human handoffs.
- Flags **store-credit / travel-voucher traps (`store_credit_only`)** and **conditional restocking-fee caveats (`conditional`)** while a clause-scoped **Negation Guard** ensures policy denials are never misflagged as promises.

### 3. Bank-Ready Chargeback Evidence Packs & Regulatory Drafts
- Generates zero-dependency US Letter **Native PDFs** (`chargeback-evidence.pdf`) ready for bank dispute portals.
- Crafts character-limit-safe dispute narratives tailored to **Chase (1,000 chars)**, **American Express (750 chars)**, **Citi (1,000 chars)**, **Capital One (800 chars)**, and **Generic US issuers (1,500 chars)**, mapped to **Visa 13.6 / 13.2 / 13.5**, **Mastercard 4853 / 4841**, and **Amex C02 / C28 / C31**.
- Drafts **CFPB** and **California AG / AB 1609** complaint text (`regulatory-complaint-pack.txt`).
- Auto-redacts **US SSNs** (hyphen/space/dot/zero-width/fullwidth), payment cards, bank account numbers, phones, emails, OTPs, and auth URLs.
- Seals everything — including `copilot-report.json`, `promise-locks.json`, `policy-snapshot.txt`, optional `screenshot.png`, and optional hash-only **RFC 3161 TSA** (`timestamp.tsr`) — into one verifiable **Sealed Evidence ZIP** (`manifest.json`) verifiable for 1-byte tampering via `livechatlens verify`.

### 4. Local Memory, Bot Bingo, Support Chat Wrapped 2026 & AB 1609 Index
- **Zero-Transcript Merchant Memory & Follow-Up Deadlines:** Stores only structured counters (zero chat text, zero PII) locally to remind you of prior unfulfilled promises, promised refund SLAs, and your FCBA 60-day / card-network 120-day windows.
- **Support Chat Wrapped 2026 & 5×5 Bot Bingo:** Quantifies your time spent (*Time-is-Money Meter*), scores the runaround (`0–100`), lights up classic support-bot clichés, and exports a **zero-PII shareable SVG card**.
- **2027 US Live-Chat AI Transparency Index:** Exports a zero-transcript, SHA-256-backed JSON entry (`livechatlens index-entry`) for community PR submissions ahead of California AB 1609. See [`docs/AB1609_TRANSPARENCY_INDEX_PROTOCOL.md`](docs/AB1609_TRANSPARENCY_INDEX_PROTOCOL.md).

---

## How LiveChatLens Compares (2026 Landscape)

| Capability | LiveChatLens (v2.2) | Probabilistic AI Detectors | Paid Consumer Dispute Apps | Forensic Page Snapshots |
|---|---|---|---|---|
| **Price & Privacy** | **$0 · Apache-2.0 · 100% Local** | Freemium · Cloud uploads | $12+/mo · Cloud uploads | $9–$199 · Paid SaaS |
| **Human Agent False Positives** | **0% FPR (Abstains as INCONCLUSIVE)** | High on polite/ESL writers | N/A | N/A |
| **Live-Chat Exit Guard & Policy Diff** | **Built-in (Real-time + Policy Hash)** | No | No | No |
| **Consumer-Agent Prompt Injection & Red Lines** | **Built-in (Visible + Hidden DOM)** | No | No | No |
| **US Bank PDF + Chase/Amex/Citi/CapOne Drafts** | **Built-in + Visa/MC/Amex Codes** | No | Partial | No |
| **SHA-256 Sealed ZIP + Independent Verifier** | **Built-in + Opt-In RFC 3161 TSA** | No | No | Yes |
| **CA AB 1609 B2B GitHub Action CI Gate** | **Built-in (`action.yml`)** | No | No | No |

---

## Verified Accuracy & Test Coverage

Every release is gated against public benchmarks, adversarial red-team suites, and an evaluation baseline (`eval/livechatlens-eval-v1.json`, 40 hand-written transcripts). Full scorecard and every miss: [`docs/ACCURACY.md`](docs/ACCURACY.md).

| Verification Suite | Result |
|---|---|
| Core & Copilot Unit Tests (`npm run test`) | **48 / 48 passed** |
| Benchmark Fixtures (`npm run benchmark`) | **11 / 11 exact match · Macro-F1 = 1.0 · Human FPR = 0%** |
| Public Eval Set (`eval/livechatlens-eval-v1.json`, 40 chats) | **96.6% accuracy when answering** (72.5% coverage, 70% strict; **0% bots called human, 0% humans called bot**) |
| Adversarial Suite (`npm run redteam`) | **52 / 52 passed** (30 US Red-Team + 10 Mixed E2E + 12 Cooperative Squads) |
| Seeded Fuzz & Mutation Engine (`npm run fuzz`) | **1,500 / 1,500 passed** (`0%` Human FPR, `0` PII leaks) |
| US Live-Chat Widget DOM Harness (`npm run test:extension-dom`) | **10 / 10 passed** (Agentforce Shadow DOM, Ada, Sierra, Intercom, Zendesk, Gorgias, Crisp, Tidio, CSS-in-JS heuristic) |

---

## California AB 1609: What the CI Gate Checks

`livechatlens ab1609` audits three observable duties on any transcript: **disclose the chatbot**, **do not impersonate a human**, and **route the customer to a human on request** (`met`, `not_met`, `not_tested`, or `not_applicable`). Pass `--fail-on-no-human-route`, `--fail-on-impersonation`, `--fail-on-dark-patterns`, or `--fail-on-late-disclosure` to fail CI builds.

Scope, as reported (verify the chaptered statutory text before relying on it):
- Applies to businesses with **over $500 million in gross annual revenue** selling to California consumers, effective **January 1, 2027**.
- Enforced by **public prosecutors only** — there is **no private right of action**; LiveChatLens drafts an informational notice for the California Attorney General rather than a private lawsuit.
- Reported civil penalties reach up to $5,000 for a first violation and $10,000 for subsequent violations. Hold-time and hospital provisions are outside transcript scope.

*LiveChatLens is an observational documentation tool — not legal advice.*

---

## Quick Start (Zero Runtime Dependencies)

```bash
# 1. Run full offline build, 48 unit tests, 11 benchmarks, and bundle Extension + Web Playground
npm run verify

# 2. Run 52-agent adversarial suite, 1,500-case fuzzer, 10-widget DOM harness & eval check
npm run redteam && npm run fuzz && npm run test:extension-dom && npm run eval:check

# 3. Export a bank-ready Chase PDF or Sealed Evidence ZIP (optionally diffed against a policy file)
node apps/cli/livechatlens.mjs transcript.txt --format pdf --issuer chase --out dispute.pdf
node apps/cli/livechatlens.mjs transcript.txt --policy returns-policy.txt --format zip --issuer amex --out sealed-pack.zip

# 4. Run the v2.2 Consumer Copilot audit (Exit Guard, Promise Locks, Policy Diff, Agent Injection, Mandate Guard)
node apps/cli/livechatlens.mjs copilot transcript.txt --policy returns-policy.txt --no-store-credit --no-fees --fail-on-agent-injection --fail-on-policy-conflict

# 5. Independently verify any exported receipt.json for 1-byte tampering
node apps/cli/livechatlens.mjs verify receipt.json

# 6. Run the California AB 1609 / US Chatbot Compliance CI Gate
node apps/cli/livechatlens.mjs ab1609 transcript.txt --fail-on-dark-patterns --fail-on-late-disclosure --fail-on-no-human-route

# 7. Generate a zero-PII Support Chat Wrapped 2026 SVG card or AB 1609 Transparency Index JSON entry
node apps/cli/livechatlens.mjs wrapped chat1.txt chat2.txt --year 2026 --format svg --out wrapped-2026.svg
node apps/cli/livechatlens.mjs index-entry transcript.txt --merchant example.com
```

---

## Load the Read-Only Chrome MV3 Extension

1. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** → select `apps/extension/`.
2. Open any US merchant support chat (or `apps/test-store/index.html`), open the **LiveChatLens** Side Panel, and click **Inspect Active Tab**.
3. *(Optional)* Switch to the merchant's Returns / Refund Policy tab and click **Capture Active Tab as Policy** to run live **Policy Diff** against the chat.
4. Click **Screenshot + Sealed ZIP** before closing the window to archive a tamper-evident dispute bundle.

---

## Live Public Data: Why This Matters in December 2026

We pulled official, CC0-licensed aggregates directly from the **US CFPB Consumer Complaint Database API** (`node scripts/analyze-cfpb-public.mjs`, 19.6M records, updated Dec 3, 2026) — full report: [`docs/2026_US_CREDIT_CARD_DISPUTE_AND_SUPPORT_REPORT.md`](docs/2026_US_CREDIT_CARD_DISPUTE_AND_SUPPORT_REPORT.md):

- **US credit card purchase/billing disputes more than doubled in 2 years:** `14,595` (2024) → `19,810` (2025) → **`31,108`** (2026 YTD through Dec 4), with **78.8%** specifically citing *"Credit card company isn't resolving a dispute about a purchase on your statement."*
- **67.0% end with "explanation only" ($0 back):** Only **23.3%** of 2026 purchase-dispute complaints resulted in monetary relief (**JPMorgan Chase: 13.0%**, **Capital One: 18.1%**, **American Express: 23.4%**, **Citibank: 40.6%**, **Bank of America: 45.2%**).
- **California is #1 in the nation** (`14,875` credit card complaints; `5,114` purchase disputes in 2026 YTD) — right ahead of **California AB 1609** taking effect on **January 1, 2027**.

---

## Contributing to the 2027 US Live-Chat AI Transparency Index (Crowdsourced, Zero-PII)

Ahead of California AB 1609 taking effect on January 1, 2027, we seeded the index by auditing 4 major live-chat platforms' own public homepage widgets on **December 4, 2026** — see the live leaderboard in [`docs/AB1609_TRANSPARENCY_INDEX_2027.md`](docs/AB1609_TRANSPARENCY_INDEX_2027.md):

| Public Homepage Widget (Dec 4, 2026) | Turn-1 AI Disclosure | Routed to Human (≤2 asks) | Flagged Friction |
|---|---|---|---|
| `intercom.com` (Fin AI) | Yes (`disclosed_first_turn`) | No (2 req — email gated) | `HANDOFF_LOOP_FRICTION` |
| `zendesk.com` (Zea AI) | Yes (`disclosed_first_turn`) | No (2 req — triage loop) | `HANDOFF_LOOP_FRICTION` |
| `gorgias.com` | No (unlabeled) | No (2 req — team offline) | `HANDOFF_LOOP_FRICTION` |
| `crisp.chat` (Hugo AI) | Turn-2 badge (`AI Answer`) | **Yes (1st request)** | None |

*Observational pre-sales widget snapshot only — not an authenticated customer portal and not a legal determination.*

**Help crowdsource the 2027 Index in 30 seconds (no git/fork needed):**
1. Inspect any US site with LiveChatLens and click **Copy AB 1609 Index JSON** (or run `node apps/cli/livechatlens.mjs index-entry chat.txt --merchant example.com`).
2. [**Submit a Site Audit via GitHub Issue Form →**](https://github.com/waterdolphinkiller/livechatlens/issues/new?template=ab1609-audit.yml) (paste ONLY the zero-PII JSON — our GitHub Action validates the schema & 64-char SHA-256 and automatically opens a PR updating the leaderboard).

Read the full neutral 4-turn audit protocol in [`docs/AB1609_TRANSPARENCY_INDEX_PROTOCOL.md`](docs/AB1609_TRANSPARENCY_INDEX_PROTOCOL.md).

---

## License & Privacy

Apache-2.0 — see [`LICENSE`](LICENSE) and [`PRIVACY_POLICY.md`](PRIVACY_POLICY.md). Zero telemetry. Zero cloud uploads. Opt-in RFC 3161 timestamping transmits only a 32-byte SHA-256 hash.
