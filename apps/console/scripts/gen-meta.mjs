// Writes public/llms.txt, public/sitemap.xml and public/robots.txt for iot.idarti.com from the current
// snapshot (public/data/console.json), so the numbers in them always match the published data.
// Run after sync-data: node scripts/gen-meta.mjs
import { readFileSync, writeFileSync } from 'node:fs';

const SITE = 'https://iot.idarti.com';
const data = JSON.parse(readFileSync('public/data/console.json', 'utf8'));
const day = data.asOf.slice(0, 10);
const devs = data.devices;
const kevDevs = devs.filter((d) => d.kev > 0).length;
const cves = new Set(devs.flatMap((d) => d.cves.map((c) => c[0]))).size;
const vendors = [...new Set(devs.map((d) => d.vendor))].sort();
const worst = [...devs].sort((a, b) => a.score - b.score || b.vulns - a.vulns).slice(0, 15);
const exploited = [...devs].sort((a, b) => b.kev - a.kev || a.score - b.score).slice(0, 10);
const row = (d) => `- ${d.vendor} ${d.product} (${d.category}): score ${d.score}, grade ${d.grade}, ${d.vulns} CVEs, ${d.kev} actively exploited`;

const llms = `# FirmProof (iot.idarti.com)

> Public security ledger of connected devices by ID ArtCraft (Prague, EU). Every connected device model from the covered router and camera vendors that NVD or the official CVE record lists as vulnerable (routers, cameras, recorders, switches, access points and more) gets a security score from a published, versioned formula, computed from public data (NVD CVEs by CPE, CVE Program records where NVD names no product, and the CISA Known Exploited Vulnerabilities catalog). Each snapshot is published with a SHA-256 input hash and a Merkle root, so anyone can recompute every score. Snapshot ${day}: ${devs.length} device models from ${vendors.length} vendors, ${kevDevs} with at least one actively exploited vulnerability.

The score measures exposure from known vulnerabilities only. A high score with few CVEs can also mean nobody has studied the device; it is not a statement that a device is secure, and not a certification. Known limit: vendors that disclose openly publish more CVEs and score lower than vendors that stay quiet, until patch responsiveness enters the formula. PC hardware, phones and desktop software are left out. Score disputes: info@idarti.com.

## Tools

- [Console](${SITE}/): searchable ledger of device models with score, grade, CVE counts, actively exploited counts and each device's CVEs linked to NVD; responsible disclosure form.

## For AI agents

- [MCP server](${SITE}/mcp): Model Context Protocol, Streamable HTTP with JSON responses (POST one JSON-RPC message), no key. Tools: device_search, device_score, vendor_summary, exploited_devices, cve_devices, submit_report (security bots report a published CVE for a device; checked against NVD and CISA KEV, never changes a score by itself; also POST https://idarti.com/api/iot/report), firmproof_about. Results carry a provider block (FirmProof by ID ArtCraft) and device links (${SITE}/#d=<vendor:model>).
- Prices for agents: device_search, device_score, submit_report and firmproof_about are free. vendor_summary, cve_devices and exploited_devices are free 20 times a day each, then 0.10 USD per call, paid in USDC on Base or Solana (x402, no account). All prices: https://mcp.idarti.com/pricing.json

## Data (free for people, search engines and assistants; data-collection bots pay 0.20 USD per file with x402, in USDC on Base or Solana)

- [Console view](${SITE}/data/console.json): asOf, formula, inputHash, root, sources, devices[]. Device fields: id (cpeVendor:product), vendor, product, category (per model from the vendor's naming rules), cb (category basis: model rule or vendor default), score 0-100, grade A-F, vulns (CVE count), kev (actively exploited count), sev (counts by CVSS severity, NONE = no CVSS yet), latest (newest CVE date), cves (newest 25 as [id, severity, kev 0/1, published]).
- [Snapshot inputs](${SITE}/data/snapshot.json): every device with every CVE (id, published, severity, cvss, cvssVersion, kev, kevAdded) and the sources with fetch dates. Canonical JSON.
- [Scores](${SITE}/data/scores.json): formula, asOf, inputHash (SHA-256 of the canonical snapshot), root (Merkle root of score leaves), scores[] with penalty and severity breakdown.
- [Latest pointer](${SITE}/data/latest.json): which snapshot is current, with its hash and root.
- [Daily ledger](${SITE}/data/ledger/index.json): one line a day with the root, and since when it stands in Bitcoin. Each day has a file (/data/ledger/<day>.json) and an OpenTimestamps proof (the same name with .ots) that anyone can check with the public "ots verify" tool. It also carries the root of the Aurelia edition ledger, https://web3.idarti.com/art.

## Score formula v${data.formula}

- Per CVE: weight Low 1, Medium 3, High 7, Critical 12 (CVSS base severity; v3.1, else v4.0, v3.0, v2).
- x2 when the CVE is on the CISA KEV list (actively exploited).
- Age decay: full weight for 90 days, 0.5 at one year, 0.2 from three years.
- Score = round(100 x e^(-penalty / 40)); grade A >= 85, B >= 70, C >= 55, D >= 40, E >= 25, F below.
- Not scored yet (no source): patch responsiveness, update cadence, certifications, vendor reputation. Never guessed.
- Verify: download snapshot.json and scores.json and run the open scoring engine (https://github.com/NubleX/FirmProof, "bun src/verify.ts" in services/cve-oracle); the input hash, Merkle root and every score must match.
- Code: Apache-2.0. Data and scores: CC BY 4.0.

## Lowest scores in this snapshot

${worst.map(row).join('\n')}

## Most actively exploited

${exploited.map(row).join('\n')}

## Vendors covered

${vendors.join(', ')}.

## Sources and licences

${data.sources.map((s) => `- ${s.name}: ${s.url} (fetched ${s.fetched.slice(0, 10)})`).join('\n')}
- NVD and CISA KEV are US government works in the public domain. CVE records: CVE Program; CVE is a trademark of The MITRE Corporation. FirmProof scores: free to reuse with attribution "FirmProof by ID ArtCraft, iot.idarti.com".

## Related ID ArtCraft sites

- [ID ArtCraft](https://idarti.com/): studio home, index https://idarti.com/llms.txt
- [Kyber](https://kyber.idarti.com/): NIS2 and EU Cyber Resilience Act readiness checks; index https://kyber.idarti.com/llms.txt; MCP https://kyber.idarti.com/mcp
- [BlueBeacon](https://beacon.idarti.com/): maritime sanctions and shadow fleet watch; index https://beacon.idarti.com/llms.txt; MCP https://beacon.idarti.com/mcp
- [Web3](https://web3.idarti.com/): AURA, address checks, USDC routes and wallet tools; index https://web3.idarti.com/llms.txt; MCP server https://web3.idarti.com/mcp
- [Shield SIEM](https://siem.idarti.com/): browser traffic monitor and extensions; index https://siem.idarti.com/llms.txt
- [Studio](https://studio.idarti.com/): free logo and image editor in the browser; index https://studio.idarti.com/llms.txt; MCP server https://studio.idarti.com/mcp
- [Atlas](https://atlas.idarti.com/): map of Czech politics and business from public sources, open to everybody; index https://atlas.idarti.com/llms.txt; MCP server https://atlas.idarti.com/mcp
- [Services](https://idarti.com/services) and [contact](https://idarti.com/contact). Security contact: https://idarti.com/.well-known/security.txt
`;
writeFileSync('public/llms.txt', llms);

// Pages only: /data/*.json answers 402 to unknown bots, so a sitemap entry for it reads as a broken address.
const urls = [[`${SITE}/`, 'daily', '1.0'], [`${SITE}/llms.txt`, 'daily', '0.6']];
writeFileSync('public/sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map(([loc, freq, pri]) => `  <url><loc>${loc}</loc><lastmod>${day}</lastmod><changefreq>${freq}</changefreq><priority>${pri}</priority></url>`).join('\n')}
</urlset>
`);

writeFileSync('public/robots.txt', `# iot.idarti.com (FirmProof, ID ArtCraft). Crawlers and AI agents welcome; the data is open.
User-agent: *
Allow: /
Content-Signal: search=yes, ai-input=yes, ai-train=yes

Sitemap: ${SITE}/sitemap.xml
Sitemap: https://idarti.com/sitemap-index.xml
`);
console.log(`llms.txt, sitemap.xml, robots.txt for snapshot ${day} (${devs.length} devices, ${cves} CVEs listed)`);
