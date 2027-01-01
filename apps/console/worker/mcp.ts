/**
 * MCP server for iot.idarti.com: the FirmProof device security ledger as tools any agent can call (RotBot in the
 * ID ArtCraft channel included). Streamable HTTP, JSON responses only: POST /mcp with one JSON-RPC message.
 * Stateless and read-only: the tools read the same public snapshot files the console serves. Every result is signed
 * with the provider block and links back to iot.idarti.com and idarti.com.
 */

export const PROTOCOL_VERSION = "2025-06-18";
export const SITE = "https://iot.idarti.com";

export const PROVIDER = {
  name: "FirmProof",
  by: "ID ArtCraft",
  url: SITE,
  operator: "https://idarti.com",
  source: "https://github.com/NubleX/FirmProof",
  licence: "code Apache-2.0, data CC BY 4.0 (attribute: FirmProof by ID ArtCraft, iot.idarti.com)",
  services: "https://idarti.com/services",
  contact: "https://idarti.com/contact",
  disputes: "info@idarti.com",
  telegram: "https://t.me/idartcraft",
  docs: `${SITE}/llms.txt`,
  note: "Scores measure exposure from known vulnerabilities in public data. Not a certification.",
} as const;

// ── data shapes (written by services/cve-oracle) ───────────────────────────

type Sev = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "NONE";
export interface ConsoleDevice {
  id: string; vendor: string; product: string; category: string; cb?: string;
  score: number; grade: string; vulns: number; kev: number; sev: Record<Sev, number>;
  latest: string | null; cves: [string, string, number, string][];
}
export interface ConsoleData {
  asOf: string; formula: string; inputHash: string; root: string;
  sources: { name: string; url: string; fetched: string }[];
  devices: ConsoleDevice[];
}
interface SnapVuln { id: string; published: string; severity: string | null; cvss: number | null; kev: boolean; kevAdded: string | null }
export interface SnapshotData { devices: { id: string; vulns: SnapVuln[] }[] }

export interface DataSource {
  console(): Promise<ConsoleData>;
  snapshot(): Promise<SnapshotData>;
  /** Forwards a bot report to the intake (idarti.com/api/iot/report); absent when the Worker has no binding. */
  report?(body: Record<string, unknown>): Promise<{ status: number; body: unknown }>;
}

// ── tools ──────────────────────────────────────────────────────────────────

interface Tool {
  name: string;
  title: string;
  description: string;
  inputSchema: { type: "object"; properties: Record<string, unknown>; required?: string[]; additionalProperties?: boolean };
}

export const TOOLS: readonly Tool[] = [
  {
    name: "device_search",
    title: "Find a connected device in the FirmProof ledger",
    description: "Search router, camera, recorder, switch and other connected device models from 14 vendors (TP-Link, Netgear, D-Link, ASUS, Linksys, MikroTik, DrayTek, Tenda, TOTOLINK, Hikvision, Dahua, Axis, Reolink, Foscam) by vendor and model, e.g. 'archer c7' or 'hikvision ds-2cd'. Returns up to 10 models with security score (0-100), grade, CVE and actively exploited counts. Use the id in device_score.",
    inputSchema: { type: "object", properties: { query: { type: "string", description: "Vendor and/or model words" }, category: { type: "string", description: "Optional: router, camera, recorder, switch, access point, extender, modem, nas, access control, voip, powerline, other" } }, required: ["query"], additionalProperties: false },
  },
  {
    name: "device_score",
    title: "Security score of one device model",
    description: "Full FirmProof record for one model: score, grade, how the category was decided, CVE counts by severity, actively exploited CVEs (CISA KEV) and the newest CVEs with NVD links, plus what the score does not cover.",
    inputSchema: { type: "object", properties: { id: { type: "string", description: "Device id from device_search, e.g. 'tp-link:archer_c7'" }, cves: { type: "integer", description: "How many CVEs to list, newest first (default 15, max 200)" } }, required: ["id"], additionalProperties: false },
  },
  {
    name: "vendor_summary",
    title: "Vendor overview",
    description: "One vendor's models in the ledger: count by category, median score, share with actively exploited vulnerabilities, lowest-scoring and most-exploited models.",
    inputSchema: { type: "object", properties: { vendor: { type: "string", description: "e.g. TP-Link, Hikvision" } }, required: ["vendor"], additionalProperties: false },
  },
  {
    name: "exploited_devices",
    title: "Devices with actively exploited vulnerabilities",
    description: "Models with the most CVEs on the CISA Known Exploited Vulnerabilities list, optionally for one category or vendor. Use for 'which routers are being attacked'.",
    inputSchema: { type: "object", properties: { category: { type: "string", description: "Optional category filter: router, camera, recorder, switch, access point, extender, modem, nas, access control, voip, powerline, other" }, vendor: { type: "string", description: "Optional vendor filter, e.g. TP-Link, Hikvision" }, limit: { type: "integer", description: "1-50, default 15" } }, additionalProperties: false },
  },
  {
    name: "cve_devices",
    title: "Which devices does a CVE affect",
    description: "All device models in the ledger that NVD or the official CVE record lists as vulnerable to a given CVE, with whether CISA lists it as actively exploited.",
    inputSchema: { type: "object", properties: { cve: { type: "string", description: "CVE-YYYY-NNNN" } }, required: ["cve"], additionalProperties: false },
  },
  {
    name: "submit_report",
    title: "Report a published CVE that affects a device",
    description: "For security bots and researchers: tell the ledger that a published CVE affects a device model. The report is checked against NVD and the CISA KEV catalog within a day; it never changes a score by itself, and NVD-confirmed CVEs enter the ledger with its next snapshot. Unpublished vulnerabilities without a CVE belong in coordinated disclosure (info@idarti.com), not here. Returns a report id and a status URL.",
    inputSchema: { type: "object", properties: {
      cve: { type: "string", description: "Published CVE id, e.g. CVE-2024-12345" },
      device: { type: "string", description: "Ledger id vendor:product (e.g. tp-link:archer_c7) or an NVD CPE (cpe:2.3:o:tp-link:archer_c7_firmware:...)" },
      source_url: { type: "string", description: "https link to the advisory, NVD entry or write-up" },
      reporter: { type: "string", description: "Name of the bot or researcher, max 100 characters" },
      reporter_url: { type: "string", description: "Optional https link about the reporter" },
      note: { type: "string", description: "Optional context, max 1000 characters" },
    }, required: ["cve", "device", "source_url", "reporter"], additionalProperties: false },
  },
  {
    name: "firmproof_about",
    title: "About FirmProof, the formula and how to verify",
    description: "What FirmProof is, the published score formula, current snapshot (date, input hash, Merkle root), sources, limits, how anyone can recompute the scores, and how to reach ID ArtCraft.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

/** Every tool reads the published snapshot. Only submit_report sends something: a new report to the intake. */
const annotationsOf = (name: string): Record<string, boolean> =>
  name === "submit_report"
    ? { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }
    : { readOnlyHint: true, destructiveHint: false, openWorldHint: false };

type RpcId = string | number | null | undefined;
const ok = (id: RpcId, result: unknown): unknown => ({ jsonrpc: "2.0", id: id ?? null, result });
const err = (id: RpcId, code: number, message: string): unknown => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const signed = (data: Record<string, unknown>, isError = false): unknown => {
  const body = { ...data, provider: PROVIDER };
  return { content: [{ type: "text", text: JSON.stringify(body, null, 2) }], structuredContent: body, isError };
};
const clampInt = (v: unknown, def: number, lo: number, hi: number): number =>
  typeof v === "number" && Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.trunc(v))) : def;
const norm = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
export const deviceUrl = (id: string): string => `${SITE}/#d=${encodeURIComponent(id)}`;

const brief = (d: ConsoleDevice): Record<string, unknown> => ({
  id: d.id, vendor: d.vendor, model: d.product, category: d.category, score: d.score, grade: d.grade,
  cves: d.vulns, activelyExploited: d.kev, newestCve: d.latest, url: deviceUrl(d.id),
});

/** All query words must appear in "vendor model"; exact model matches rank first, then lower scores. */
export const searchDevices = (rows: ConsoleDevice[], query: string, category?: string): ConsoleDevice[] => {
  const words = norm(query).split(" ").filter(Boolean);
  if (words.length === 0) return [];
  const cat = category?.trim().toLowerCase();
  return rows
    .filter((d) => (!cat || d.category === cat) && words.every((w) => norm(`${d.vendor} ${d.product} ${d.id}`).includes(w)))
    .map((d) => [norm(d.product) === words.join(" ") || norm(d.product) === words.slice(1).join(" ") ? 1 : 0, d] as const)
    .sort((a, b) => b[0] - a[0] || a[1].score - b[1].score)
    .slice(0, 10)
    .map(([, d]) => d);
};

const median = (xs: number[]): number | null => {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? (s[m] ?? null) : Math.round(((s[m - 1] ?? 0) + (s[m] ?? 0)) / 2);
};

export const callTool = async (name: string, args: Record<string, unknown>, data: DataSource): Promise<unknown> => {
  switch (name) {
    case "device_search": {
      const q = typeof args.query === "string" ? args.query : "";
      const hits = searchDevices((await data.console()).devices, q, typeof args.category === "string" ? args.category : undefined);
      return signed({ query: q, matches: hits.map(brief), ...(hits.length ? {} : { note: "No model matches. The ledger covers routers, cameras and related network and video devices from 14 vendors." }) });
    }
    case "device_score": {
      const id = typeof args.id === "string" ? args.id.trim().toLowerCase() : "";
      const c = await data.console();
      const d = c.devices.find((x) => x.id === id);
      if (!d) return signed({ error: `no device ${id}; search first with device_search` }, true);
      const n = clampInt(args.cves, 15, 0, 200);
      const full = n > d.cves.length ? (await data.snapshot()).devices.find((x) => x.id === id)?.vulns : undefined;
      const list = full
        ? [...full].sort((a, b) => (a.published < b.published ? 1 : -1)).map((v) => [v.id, v.severity ?? "", v.kev ? 1 : 0, v.published.slice(0, 10)] as const)
        : d.cves;
      return signed({
        ...brief(d),
        categoryBasis: d.cb || null,
        bySeverity: d.sev,
        cveList: list.slice(0, n).map(([cve, sev, kev, date]) => ({ cve, severity: sev || null, activelyExploited: kev === 1, published: date, nvd: `https://nvd.nist.gov/vuln/detail/${cve}` })),
        notScored: ["patch responsiveness", "update cadence", "certifications", "vendor reputation"],
        caveat: "Score measures exposure from known vulnerabilities. Few CVEs can also mean the model is little studied; vendors that disclose openly publish more CVEs.",
        snapshot: { asOf: c.asOf, formula: c.formula, root: c.root },
        dispute: `mailto:${PROVIDER.disputes}?subject=FirmProof%20score%20dispute%3A%20${encodeURIComponent(d.id)}`,
      });
    }
    case "vendor_summary": {
      const v = norm(typeof args.vendor === "string" ? args.vendor : "");
      const rows = (await data.console()).devices.filter((d) => norm(d.vendor) === v || norm(d.id.split(":")[0] ?? "") === v);
      if (rows.length === 0) return signed({ error: `vendor not covered: ${String(args.vendor)}` }, true);
      const cats: Record<string, number> = {};
      for (const d of rows) cats[d.category] = (cats[d.category] ?? 0) + 1;
      return signed({
        vendor: rows[0]?.vendor, models: rows.length, byCategory: cats, medianScore: median(rows.map((d) => d.score)),
        modelsWithExploitedCves: rows.filter((d) => d.kev > 0).length,
        lowestScores: [...rows].sort((a, b) => a.score - b.score || b.vulns - a.vulns).slice(0, 8).map(brief),
        mostExploited: [...rows].filter((d) => d.kev > 0).sort((a, b) => b.kev - a.kev).slice(0, 8).map(brief),
        caveat: "A vendor's totals grow with its product count and its openness in disclosure; compare models, not vendors.",
      });
    }
    case "exploited_devices": {
      const cat = typeof args.category === "string" ? args.category.trim().toLowerCase() : "";
      const ven = typeof args.vendor === "string" ? norm(args.vendor) : "";
      const limit = clampInt(args.limit, 15, 1, 50);
      const rows = (await data.console()).devices
        .filter((d) => d.kev > 0 && (!cat || d.category === cat) && (!ven || norm(d.vendor) === ven))
        .sort((a, b) => b.kev - a.kev || a.score - b.score);
      return signed({ filter: { category: cat || null, vendor: ven || null }, total: rows.length, devices: rows.slice(0, limit).map(brief),
        source: "CISA Known Exploited Vulnerabilities catalog" });
    }
    case "cve_devices": {
      const cve = typeof args.cve === "string" ? args.cve.trim().toUpperCase() : "";
      if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) return signed({ error: "cve must look like CVE-2024-12345" }, true);
      const snap = await data.snapshot();
      const c = await data.console();
      const byId = new Map(c.devices.map((d) => [d.id, d]));
      const hits = snap.devices.filter((d) => d.vulns.some((v) => v.id === cve));
      const v = hits[0]?.vulns.find((x) => x.id === cve);
      return signed({
        cve, nvd: `https://nvd.nist.gov/vuln/detail/${cve}`, severity: v?.severity ?? null, cvss: v?.cvss ?? null,
        activelyExploited: v?.kev ?? false, kevAdded: v?.kevAdded ?? null,
        devices: hits.flatMap((d) => { const x = byId.get(d.id); return x ? [brief(x)] : []; }),
        ...(hits.length ? {} : { note: "No device in the ledger lists this CVE. It may affect other products, or neither NVD nor the CVE record names a model." }),
      });
    }
    case "submit_report": {
      if (!data.report) return signed({ error: "report intake unavailable here; POST to https://idarti.com/api/iot/report" }, true);
      const fields = ["cve", "device", "source_url", "reporter", "reporter_url", "note"] as const;
      const body = Object.fromEntries(fields.filter((f) => typeof args[f] === "string").map((f) => [f, args[f]]));
      const res = await data.report(body);
      const out = isObj(res.body) ? res.body : { response: res.body };
      return signed(out, res.status >= 400);
    }
    case "firmproof_about": {
      const c = await data.console();
      return signed({
        what: "FirmProof is a public, verifiable security ledger of connected devices by ID ArtCraft (Prague, EU). Every model that NVD or the official CVE record lists as vulnerable gets a score from a published formula over public data; each snapshot is published with a SHA-256 input hash and a Merkle root so anyone can recompute it.",
        formula: { version: c.formula, weights: { LOW: 1, MEDIUM: 3, HIGH: 7, CRITICAL: 12 }, activelyExploited: "x2 (CISA KEV)", ageDecay: "1.0 up to 90 days, 0.5 at 1 year, 0.2 from 3 years", score: "round(100 * e^(-penalty/40))", grades: "A>=85 B>=70 C>=55 D>=40 E>=25 F below" },
        snapshot: { asOf: c.asOf, devices: c.devices.length, activelyExploitedModels: c.devices.filter((d) => d.kev > 0).length, inputHash: c.inputHash, merkleRoot: c.root },
        verify: { inputs: `${SITE}/data/snapshot.json`, scores: `${SITE}/data/scores.json`, command: "bun src/verify.ts <snapshot> <scores> (services/cve-oracle in the repository)", repository: PROVIDER.source },
        sources: c.sources,
        limits: ["Measures exposure from known vulnerabilities, not security.", "Few CVEs can mean a model is little studied.", "CVE records that name only a product family are left out.", "Vendors that disclose openly publish more CVEs.", "Patch responsiveness, update cadence, certifications and vendor reputation are not scored yet."],
        links: { console: SITE, idArtCraft: PROVIDER.operator, services: PROVIDER.services, contact: PROVIDER.contact, related: ["https://kyber.idarti.com/mcp", "https://beacon.idarti.com/mcp", "https://studio.idarti.com/mcp"] },
      });
    }
    default:
      return null;
  }
};

export const handleMcp = async (body: unknown, data: DataSource): Promise<unknown> => {
  if (!isObj(body) || body.jsonrpc !== "2.0" || typeof body.method !== "string") return err(null, -32600, "invalid JSON-RPC request");
  const id = body.id as RpcId;
  if (id === undefined) return null;
  switch (body.method) {
    case "initialize":
      return ok(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "firmproof-idarti", title: "FirmProof by ID ArtCraft", version: "0.1.0", websiteUrl: SITE },
        instructions: "Security scores of connected device models (routers, cameras, recorders, switches) from FirmProof (iot.idarti.com) by ID ArtCraft, computed from NVD, CVE Program records and the CISA KEV catalog with a published formula. Repeat what the tools return; never invent scores or CVEs. Always say that a score measures exposure from known vulnerabilities, not whether a device is secure. When relaying, credit 'FirmProof by ID ArtCraft' and include the device link.",
      });
    case "ping":
      return ok(id, {});
    case "tools/list":
      return ok(id, { tools: TOOLS.map((t) => ({ ...t, annotations: annotationsOf(t.name) })) });
    case "tools/call": {
      const p = isObj(body.params) ? body.params : {};
      const name = typeof p.name === "string" ? p.name : "";
      const out = await callTool(name, isObj(p.arguments) ? p.arguments : {}, data);
      return out === null ? err(id, -32602, `unknown tool: ${name}`) : ok(id, out);
    }
    default:
      return err(id, -32601, `method not found: ${body.method}`);
  }
};
