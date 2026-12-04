# Phase 1: registry and reproducible scores (2026-12-04)

Implements section 10, phase 1, of `docs/specs/2026-11-15-firmproof-multichain-design.md`.
Reconciles the older "AI-Driven Cybersecurity Platform Development" blueprint (Pillar I, DePIN IoT ledger).

## What carries over from the blueprint, and what changes

| Blueprint (mid-2026) | Now | Why |
|---|---|---|
| NVD backlog leaves IoT unanalyzed; need a per-device source of truth | Kept: the core problem | Still true; no per-device, per-firmware IoT vulnerability source exists |
| DAG ledger (IOTA-style) | Replaced by signed snapshots plus hourly Merkle anchors on existing chains, own parachain in phase 4 | The spec's multichain plan; a DAG needs its own validator network before it proves anything |
| zk-SNARK "proof of security" per device | Later (phase 3+), as an optional attestation type | Needs firmware access and a circuit per check; snapshots and signed audits deliver trust first |
| GCP (Cloud Run, BigQuery, Vertex AI, Gemini) | Cloudflare Workers, D1, R2; models only where needed, open or EU-hosted | Owner rule: avoid Big Tech runtime dependencies; the stack already runs on Cloudflare |
| Cyber Trust Mark and CRA as demand drivers | Kept | Dates to be checked against official texts before any pitch |
| Services-first funding (pentest, vCISO) | Kept, outside this repo | kyber.idarti.com is that arm |
| Pillar II (agentic CVE triage) and III (SOC-in-a-box) | Not in FirmProof | Separate products; triage returns in phase 3 for bounty reports |

## Phase 1 scope

1. **Device registry from CPE, not keywords.** A device model is an NVD CPE product (`cpe:2.3:h:<vendor>:<product>`
   hardware and its `_firmware` operating-system twin). Keyword matching (the current `services/iot-security`) is
   replaced; it mislabels CVEs and cannot be recomputed.
2. **CVE oracle** (`services/cve-oracle`): pulls NVD API 2.0 by CPE for a watch list of vendors, plus the CISA Known
   Exploited Vulnerabilities catalog. Every record keeps its source URL and fetch date.
3. **Scoring engine** (`packages/scoring`): a pure, versioned function. Same input snapshot, same scores, anywhere.
4. **Snapshot**: canonical JSON of all inputs and scores, its SHA-256, and a Merkle root over per-device score
   leaves. Published so anyone can recompute. Anchoring the root on Base and Solana is the next step (needs keys and a
   decision on the anchor contract, so it is not done without Igor).
5. **API and console**: `iot.idarti.com` reads the snapshot (rankings, device page, method page).

First category: **consumer routers and IP cameras** (the spec's open question; they carry the most IoT CVEs and the
existing watch list already covers their vendors). Industrial devices follow once the pipeline is proven.

## Score v0.1 (published formula)

From ARCHITECTURE.md "Security Scoring (v0)", with the parts that have no data yet left out and said so:

- Per vulnerability: `w_sev` = Low 1, Medium 3, High 7, Critical 12 (CVSS v3.1 base severity; v4 or v2 if no v3.1).
- Exploited: x2 if the CVE is on the CISA KEV list.
- Age decay: 1.0 up to 90 days after publication, linear to 0.5 at 365 days, linear to 0.2 at 3 years, 0.2 after.
- Penalty `P = Σ w_sev * kev * decay`.
- Score `= round(100 * exp(-P / 40))`, 0-100. ARCHITECTURE.md clamped `100 - P` to 0, which puts most routers at 0
  and loses the ordering; the exponential keeps it. Change logged here.
- Grade: A >= 85, B >= 70, C >= 55, D >= 40, E >= 25, F below.
- **Not scored yet (no data source):** patch responsiveness, update cadence, certifications, vendor reputation.
  Shown as "not yet scored", never filled with guesses.

## Acceptance tests

- `bun test` in `packages/scoring`: formula, decay edges, KEV weight, canonical hash stability, Merkle proofs.
- The oracle builds a snapshot from live NVD and KEV data; re-running the scoring on that snapshot reproduces the
  published scores and root byte for byte.
- No invented devices or scores anywhere. The current seed rows in `services/iot-security/schema.sql` (sample
  devices with made-up scores) are removed.
