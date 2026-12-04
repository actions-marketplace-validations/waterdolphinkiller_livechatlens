# 2026 US Credit Card Dispute & Support Friction Report (Official CFPB Data)

> **Data Source:** Official US Consumer Financial Protection Bureau (CFPB) Consumer Complaint Database API v1 (`CC0` Public Domain)  
> **CFPB Database Snapshot:** 19,639,473 total records (last updated `2026-12-03T12:00:00-05:00`)  
> **Reproduce in 1 command:** `node scripts/analyze-cfpb-public.mjs` (zero scraping, zero PII, 100% public government API)

---

## Executive Findings (Jan 1 – Dec 4, 2026)

1. **2026 YTD US credit card complaints (91,793) have already surpassed all of 2025 (89,978)** with nearly a month still left in the year.
2. **"Problem with a purchase shown on your statement" (billing & merchant chargeback disputes) is the #1 credit card complaint category in the United States** — accounting for **31,108** CFPB complaints in 2026 YTD (**33.9%** of all credit card complaints, up from 19,810 in 2025 and 14,595 in 2024).
3. **Most consumers walk away with an explanation, not money back:** Across all 2026 US credit card purchase-dispute complaints, **67.0%** (20,829) were closed with *"explanation only"*, while just **23.3%** (7,244) resulted in *"monetary relief"*.
4. **California is the #1 state in the nation for credit card & billing-dispute complaints** — **14,875** credit card complaints (**16.2%** of US total) and **5,114** statement-purchase disputes (**16.4%**) — right ahead of **California AB 1609** taking effect on **January 1, 2027**.

---

## 1. Three-Year Trend (2024 vs. 2025 vs. 2026 YTD)

| Official CFPB Category | 2024 (Full Year) | 2025 (Full Year) | 2026 YTD (through 2026-12-04) |
|---|---:|---:|---:|
| All US Credit Card Complaints | 75,989 | 89,978 | **91,793** |
| Credit Card: *"Problem with a purchase shown on your statement"* | 14,595 | 19,810 | **31,108** |
| Cross-Product: *"Problem with customer service"* | 699 | 1,153 | **1,088** |

---

## 2. Inside 2026 Statement-Purchase Disputes (Sub-Issues)

| CFPB Sub-Issue (2026 YTD) | Complaints | Share |
|---|---:|---:|
| Credit card company isn't resolving a dispute about a purchase on your statement | 24,522 | 78.8% |
| Card was charged for something you did not purchase with the card | 5,891 | 18.9% |
| Overcharged for something you did purchase with the card | 695 | 2.2% |

---

## 3. Outcomes by Top US Credit Card Issuers (2026 YTD Purchase Disputes)

| Card Issuer (CFPB Company Name) | 2026 Purchase Disputes | Closed with Monetary Relief | Closed with Explanation Only |
|---|---:|---:|---:|
| **CITIBANK, N.A.** | 4,777 | 1,939 (**40.6%**) | 2,491 (52.1%) |
| **CAPITAL ONE FINANCIAL CORPORATION** | 4,474 | 808 (**18.1%**) | 3,340 (74.7%) |
| **BANK OF AMERICA, NATIONAL ASSOCIATION** | 2,976 | 1,344 (**45.2%**) | 1,162 (39%) |
| **SYNCHRONY FINANCIAL** | 2,414 | 374 (**15.5%**) | 1,701 (70.5%) |
| **JPMORGAN CHASE & CO.** | 2,400 | 313 (**13%**) | 1,900 (79.2%) |
| **AMERICAN EXPRESS COMPANY** | 2,087 | 489 (**23.4%**) | 1,437 (68.9%) |

> **Why documentation matters:** When a merchant or its AI chatbot promises a refund or denies a cancellation and later submits contradictory records to your card issuer, unverified screenshots rarely overturn a merchant representment. LiveChatLens captures a PII-redacted native PDF, issuer-tailored narrative (Chase / Amex / Citi / Capital One), SHA-256 Promise Lock chain, and Policy Diff contradiction snapshot before the chat window closes.

---

## 4. Top US States for Credit Card Purchase Disputes (2026 YTD)

| Rank | State | 2026 Purchase Disputes | Share of US |
|---:|---|---:|---:|
| 1 | **CA** | 5,114 | 16.4% |
| 2 | **FL** | 3,352 | 10.8% |
| 3 | **NY** | 2,780 | 8.9% |
| 4 | **TX** | 2,625 | 8.4% |
| 5 | **NJ** | 1,236 | 4.0% |
| 6 | **GA** | 1,125 | 3.6% |
| 7 | **IL** | 1,084 | 3.5% |
| 8 | **PA** | 1,018 | 3.3% |

---

## 5. Independent Verification (Reproduce Every Number via `curl`)

- **2026 Credit Card Complaints:** `https://www.consumerfinance.gov/data-research/consumer-complaints/search/api/v1/?size=0&product=Credit+card&date_received_min=2026-01-01&date_received_max=2026-12-04`
- **2026 Statement-Purchase Disputes:** `https://www.consumerfinance.gov/data-research/consumer-complaints/search/api/v1/?size=0&product=Credit+card&issue=Problem+with+a+purchase+shown+on+your+statement&date_received_min=2026-01-01&date_received_max=2026-12-04`
- **2026 Customer Service Complaints:** `https://www.consumerfinance.gov/data-research/consumer-complaints/search/api/v1/?size=0&issue=Problem+with+customer+service&date_received_min=2026-01-01&date_received_max=2026-12-04`

*Note: CFPB complaint counts reflect consumer submissions and company responses, not findings of legal violation. This report is informational research, not legal advice.*
