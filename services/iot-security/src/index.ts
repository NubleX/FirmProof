/**
 * idarti.com/api/iot/*: report intake for security bots, checked daily against NVD and CISA KEV.
 * The device ledger itself (scores, MCP, data files) lives at iot.idarti.com; this Worker never sets a score.
 * Replaces the 2025 worker, whose endpoints made up findings and let anyone change a score unauthenticated.
 */
import { DISCLOSURE, LEDGER, MAX_BODY_BYTES, newReportId, parseReport, publicReport, verdict, type NvdCve, type Report, type ReportStatus } from "./reports";

interface D1Result<T> { results: T[] }
interface D1Stmt {
  bind(...v: unknown[]): D1Stmt;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<D1Result<T>>;
  run(): Promise<unknown>;
}
interface D1 { prepare(sql: string): D1Stmt }
interface Kv {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
}
interface Ctx { waitUntil(p: Promise<unknown>): void }
export interface Env {
  idarti_db: D1;
  IOT_DISCLOSURES: Kv;
  IOT_ADMIN_KEY?: string;
  NVD_API_KEY?: string;
}

const PER_IP_PER_DAY = 30;
const PER_SERVICE_PER_DAY = 300;
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const RETIRED = ["/rankings", "/device", "/scan", "/traffic", "/ledger"];

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, x-api-key",
};
const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body, null, 2), { status, headers: { "content-type": "application/json; charset=utf-8", ...CORS } });

interface Row {
  id: string; cve: string; vendor: string; product: string; source_url: string; reporter: string;
  reporter_url: string | null; note: string | null; status: ReportStatus; kev: number;
  submitted_at: string; checked_at: string | null; reason: string | null;
}
const fromRow = (r: Row): Report => ({
  id: r.id, cve: r.cve, vendor: r.vendor, product: r.product, sourceUrl: r.source_url, reporter: r.reporter,
  reporterUrl: r.reporter_url, note: r.note, status: r.status, kev: r.kev === 1,
  submittedAt: r.submitted_at, checkedAt: r.checked_at, reason: r.reason,
});

const timingSafeEqual = (a: string, b: string): boolean => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
};
const isAdmin = (req: Request, env: Env): boolean => {
  const key = req.headers.get("x-api-key") ?? "";
  return Boolean(env.IOT_ADMIN_KEY) && timingSafeEqual(key, env.IOT_ADMIN_KEY ?? "");
};

/** Counts one submission; false when the caller is over its daily limit. */
/**
 * Internet requests always carry cf-connecting-ip, set by Cloudflare. Service-binding calls (the iot MCP tool) carry
 * none, so only they can name their caller in x-client-ip; anything else falls back to one shared service bucket.
 */
export const callerBucket = (req: Request): { bucket: string; limit: number } => {
  const ip = req.headers.get("cf-connecting-ip");
  if (ip) return { bucket: `ip:${ip}`, limit: PER_IP_PER_DAY };
  const forwarded = req.headers.get("x-client-ip")?.trim();
  if (forwarded && /^[0-9a-fA-F:.]{3,45}$/.test(forwarded)) return { bucket: `ip:${forwarded}`, limit: PER_IP_PER_DAY };
  return { bucket: "service", limit: PER_SERVICE_PER_DAY };
};

const allow = async (env: Env, req: Request): Promise<boolean> => {
  const { bucket, limit } = callerBucket(req);
  const key = `rl:${bucket}:${new Date().toISOString().slice(0, 10)}`;
  const n = Number((await env.IOT_DISCLOSURES.get(key)) ?? "0");
  if (n >= limit) return false;
  await env.IOT_DISCLOSURES.put(key, String(n + 1), { expirationTtl: 172_800 });
  return true;
};

const readBody = async (req: Request): Promise<unknown> => {
  if (Number(req.headers.get("content-length") ?? "0") > MAX_BODY_BYTES) throw new Error("too_large");
  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) throw new Error("too_large");
  return JSON.parse(raw) as unknown;
};

export const submit = async (req: Request, env: Env): Promise<Response> => {
  let body: unknown;
  try {
    body = await readBody(req);
  } catch (e) {
    return e instanceof Error && e.message === "too_large" ? json({ error: "request too large" }, 413) : json({ error: "send a JSON body" }, 400);
  }
  const parsed = parseReport(body);
  if (!parsed.ok) return json({ error: parsed.error }, 400);
  const r = parsed.value;
  if (!(await allow(env, req))) return json({ error: "daily report limit reached, try tomorrow" }, 429);
  // One report per reporter for a CVE and device: a first reporter cannot claim the pair for everyone else.
  const existing = await env.idarti_db.prepare("SELECT * FROM iot_reports WHERE cve = ? AND vendor = ? AND product = ? AND reporter = ?").bind(r.cve, r.vendor, r.product, r.reporter).first<Row>();
  if (existing) return json({ duplicate: true, report: publicReport(fromRow(existing)) });
  const now = new Date();
  const id = newReportId(now, crypto.getRandomValues(new Uint8Array(6)));
  await env.idarti_db.prepare(
    "INSERT INTO iot_reports (id, cve, vendor, product, source_url, reporter, reporter_url, note, status, kev, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?)",
  ).bind(id, r.cve, r.vendor, r.product, r.sourceUrl, r.reporter, r.reporterUrl, r.note, now.toISOString()).run();
  const report: Report = { ...r, id, status: "pending", kev: false, submittedAt: now.toISOString(), checkedAt: null, reason: null };
  return json({
    report: publicReport(report),
    next: "Checked against NVD and the CISA KEV catalog within a day. A report never changes a score; NVD-confirmed CVEs enter the ledger with its next snapshot.",
    ledger: LEDGER,
  }, 201);
};

const list = async (url: URL, env: Env): Promise<Response> => {
  const status = url.searchParams.get("status") ?? "verified";
  if (!["pending", "verified", "mismatch", "unconfirmed"].includes(status)) return json({ error: "status: pending, verified, mismatch or unconfirmed" }, 400);
  const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") ?? "50") || 50));
  const { results } = await env.idarti_db.prepare("SELECT * FROM iot_reports WHERE status = ? ORDER BY submitted_at DESC LIMIT ?").bind(status, limit).all<Row>();
  return json({ status, count: results.length, reports: results.map((r) => publicReport(fromRow(r))) });
};

// ── daily check ────────────────────────────────────────────────────────────

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

const loadKev = async (): Promise<Set<string>> => {
  const res = await fetch(KEV_URL, { headers: { "user-agent": "FirmProof (iot.idarti.com)" } });
  if (!res.ok) throw new Error(`KEV ${res.status}`);
  const data = (await res.json()) as { vulnerabilities?: { cveID: string }[] };
  return new Set((data.vulnerabilities ?? []).map((v) => v.cveID));
};

const nvdCve = async (id: string, apiKey?: string): Promise<NvdCve | null> => {
  const res = await fetch(`${NVD_URL}?cveId=${encodeURIComponent(id)}`, { headers: { "user-agent": "FirmProof (iot.idarti.com)", ...(apiKey ? { apiKey } : {}) } });
  if (!res.ok) throw new Error(`NVD ${res.status}`);
  const data = (await res.json()) as { vulnerabilities?: { cve: NvdCve }[] };
  return data.vulnerabilities?.[0]?.cve ?? null;
};

/** Checks pending reports against NVD (5 requests per 30 s without a key, 50 with one). */
export const checkPending = async (env: Env, now = new Date()): Promise<{ checked: number; verified: number; errors: number }> => {
  const batch = env.NVD_API_KEY ? 100 : 20;
  const pause = env.NVD_API_KEY ? 700 : 6_500;
  const { results } = await env.idarti_db.prepare("SELECT * FROM iot_reports WHERE status = 'pending' ORDER BY checked_at IS NOT NULL, checked_at, submitted_at LIMIT ?").bind(batch).all<Row>();
  if (!results.length) return { checked: 0, verified: 0, errors: 0 };
  const kev = await loadKev().catch(() => null);
  let verified = 0;
  let errors = 0;
  for (const [i, row] of results.entries()) {
    if (i > 0) await sleep(pause);
    const r = fromRow(row);
    try {
      const v = verdict(r, await nvdCve(r.cve, env.NVD_API_KEY), now);
      if (v.status === "verified") verified++;
      await env.idarti_db.prepare("UPDATE iot_reports SET status = ?, reason = ?, kev = ?, checked_at = ? WHERE id = ?")
        .bind(v.status, v.reason, kev?.has(r.cve) ? 1 : 0, now.toISOString(), r.id).run();
    } catch {
      errors++; // NVD unreachable or limited: the report stays pending for the next run
    }
  }
  return { checked: results.length, verified, errors };
};

export default {
  async scheduled(_event: unknown, env: Env, ctx: Ctx): Promise<void> {
    ctx.waitUntil(checkPending(env));
  },

  async fetch(req: Request, env: Env): Promise<Response> {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url);
    const path = url.pathname.replace(/^\/api\/iot/, "") || "/";
    try {
      if (path === "/health" || path === "/") {
        return json({ worker: "iot-security", status: "ok", purpose: "report intake for security bots; the ledger is at iot.idarti.com",
          endpoints: { "POST /api/iot/report": "submit a published CVE for a device", "GET /api/iot/report/<id>": "status of one report", "GET /api/iot/reports?status=verified": "list reports" },
          report_fields: { cve: "CVE-2024-12345", cpe: "cpe:2.3:o:vendor:product_firmware:... or device: vendor:product", source_url: "https link", reporter: "bot or researcher name", reporter_url: "optional https link", note: "optional, max 1000 characters" },
          disclosure: DISCLOSURE, ledger: LEDGER, mcp: `${LEDGER}/mcp` });
      }
      if (path === "/report" || path === "/disclosure") {
        if (req.method !== "POST") return json({ error: "use POST" }, 405);
        return submit(req, env);
      }
      if (path.startsWith("/report/") && req.method === "GET") {
        const row = await env.idarti_db.prepare("SELECT * FROM iot_reports WHERE id = ?").bind(path.slice(8)).first<Row>();
        return row ? json({ report: publicReport(fromRow(row)) }) : json({ error: "no such report" }, 404);
      }
      if (path === "/reports" && req.method === "GET") return list(url, env);
      if (path === "/update") {
        if (req.method !== "POST") return json({ error: "use POST" }, 405);
        if (!isAdmin(req, env)) return json({ error: "admin key required" }, 401);
        return json(await checkPending(env));
      }
      if (RETIRED.includes(path)) {
        return json({ error: "retired", message: "Device scores now come from the FirmProof ledger.", ledger: LEDGER, mcp: `${LEDGER}/mcp`, data: `${LEDGER}/llms.txt` }, 410);
      }
      return json({ error: "not found", see: `${url.origin}/api/iot/health` }, 404);
    } catch {
      return json({ error: "internal error" }, 500);
    }
  },
};
