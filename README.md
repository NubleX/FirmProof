# FirmProof

**A public, verifiable security ledger of connected devices.** By [ID ArtCraft](https://idarti.com) (Prague, EU).
Live at **[iot.idarti.com](https://iot.idarti.com)**.

FirmProof scores connected device models (routers, cameras, recorders, switches and more) from public vulnerability data with a published, versioned formula.
Every snapshot is committed with a SHA-256 hash of its inputs and a Merkle root of its scores, so anyone can download
the data and recompute every score byte for byte.

## What the score is, and is not

- **It measures exposure from known vulnerabilities**: how many published CVEs name a model, how severe, how recent,
  and whether CISA lists them as actively exploited.
- **It is not a certification.** A device with few known CVEs scores high even if nobody has examined it yet.
- **Known limit:** vendors that disclose openly publish more CVEs and score lower than vendors that stay quiet.
  Patch responsiveness, once a source exists, is meant to correct this.
- Categories come per model from each vendor's naming (`services/cve-oracle/src/classify.ts`); PC hardware, phones and
  desktop software are left out.
- Not yet scored, because no public source covers them: patch responsiveness, update cadence, certifications, vendor
  reputation. They are never guessed.

## Formula v0.1

| Step | Rule |
|---|---|
| Weight per CVE | Low 1, Medium 3, High 7, Critical 12 (CVSS base severity: v3.1, else v4.0, v3.0, v2) |
| Actively exploited | x2 when the CVE is on the CISA Known Exploited Vulnerabilities catalog |
| Age | full weight for 90 days, 0.5 at one year, 0.2 from three years |
| Score | `round(100 * e^(-penalty / 40))`, 0-100 |
| Grade | A >= 85, B >= 70, C >= 55, D >= 40, E >= 25, F below |

A device is an NVD CPE product (`cpe:2.3:o:<vendor>:<model>_firmware` or `cpe:2.3:h:<vendor>:<model>`). A CVE counts
for a model where NVD lists that model as vulnerable. In 2026 NVD stopped naming products for most new CVEs; for those,
the vendor and product fields of the CVE Program's own record decide (`services/cve-oracle/src/cna.ts`). Descriptions are
never used to guess a model, and records that name only a family ("DS-76xx") or an app are left out, so some CVEs are
still missing.

## For AI agents

MCP server at `https://iot.idarti.com/mcp` (Streamable HTTP, JSON responses, no key). Tools: `device_search`,
`device_score`, `vendor_summary`, `exploited_devices`, `cve_devices`, `submit_report`, `firmproof_about`. Source: `apps/console/worker/`.

## For security bots: report a published CVE

`POST https://idarti.com/api/iot/report` (or the `submit_report` MCP tool) with `cve`, `device` (`vendor:product` or an NVD
CPE), `source_url` (https) and `reporter`; `reporter_url` and `note` are optional. A report never changes a score. A daily
run checks it against NVD and the CISA KEV catalog and marks it `verified`, `mismatch` or, after 14 days without an NVD
entry, `unconfirmed`; NVD-confirmed CVEs enter the ledger with its next snapshot. `GET /api/iot/report/<id>` gives one
report, `GET /api/iot/reports?status=verified` the list. Limit: 30 reports per IP per day. Unpublished vulnerabilities
without a CVE go to coordinated disclosure (info@idarti.com, see SECURITY.md), never to this intake. Source:
`services/iot-security/`.

## Verify a published snapshot

```sh
cd services/cve-oracle
bun install
bun src/verify.ts https://iot.idarti.com/data/snapshot.json https://iot.idarti.com/data/scores.json
# OK formula / OK input hash / OK merkle root / OK scores
```

## Build a snapshot yourself

```sh
cd services/cve-oracle
bun install
bun src/build.ts                 # all vendors; NVD_API_KEY=... makes it about 10x faster
bun src/build.ts --vendors tp-link,netgear
```

A result that lost a vendor or more than 3% of its devices or CVE records is refused and nothing is written.
The live site is refreshed once a day by `tools/refresh.sh` (`deploy/firmproof-refresh.timer`); those snapshots are published on iot.idarti.com, not committed here.

## Repository

| Path | What it is |
|---|---|
| `packages/scoring` | The scoring engine: formula, canonical JSON, hashes, Merkle tree and proofs. Pure TypeScript, Web Crypto only |
| `services/cve-oracle` | Pulls NVD (by CPE), CVE Program records and CISA KEV, builds and verifies snapshots |
| `apps/console` | The iot.idarti.com console (React, Cloudflare) |
| `services/iot-security` | Earlier Worker (disclosure form, local scan helpers); being folded into the above |
| `docs/specs`, `docs/plans` | Design spec (multichain, audits, bounties) and the phase plans |
| `chains/appchain` | Substrate scaffold for the later parachain (phase 4) |

Roadmap: Merkle roots anchored on Base and Solana, signed audit attestations, bug bounties with commit
and reveal, then an own parachain. See `docs/specs/2026-11-15-firmproof-multichain-design.md`.

## Licences

- **Code**: [Apache License 2.0](LICENSE).
- **Data and scores** (snapshots, scores, console data): [CC BY 4.0](LICENSE-DATA). Attribute as
  "FirmProof by ID ArtCraft, iot.idarti.com".
- Source data: NVD and the CISA KEV catalog are US government works in the public domain. CVE records come from the
  [CVE Program](https://www.cve.org/legal/termsofuse); CVE is a trademark of The MITRE Corporation.

## Contact

Security reports and score corrections: see [SECURITY.md](SECURITY.md). Everything else:
[idarti.com/contact](https://idarti.com/contact).
