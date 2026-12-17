import { describe, expect, it } from "bun:test";
import worker, { callerBucket, checkPending, type Env } from "./index";
import { deviceOf, parseReport, verdict, type NvdCve } from "./reports";

const good = { cve: "cve-2024-12345", cpe: "cpe:2.3:o:tp-link:archer_c7_firmware:*:*:*:*:*:*:*:*", source_url: "https://example.org/advisory", reporter: "scanner-bot" };

describe("parseReport", () => {
  it("accepts a CPE or a ledger id and normalises them", () => {
    const a = parseReport(good);
    expect(a.ok && a.value).toMatchObject({ cve: "CVE-2024-12345", vendor: "tp-link", product: "archer_c7" });
    const b = parseReport({ ...good, cpe: undefined, device: "TP-Link:Archer_C7" });
    expect(b.ok && b.value.product).toBe("archer_c7");
  });
  it("refuses a report without a CVE and points to coordinated disclosure", () => {
    const r = parseReport({ ...good, cve: undefined });
    expect(!r.ok && r.error).toContain("info@idarti.com");
  });
  it("refuses bad fields", () => {
    expect(parseReport({ ...good, cve: "CVE-24-1" }).ok).toBe(false);
    expect(parseReport({ ...good, source_url: "http://example.org" }).ok).toBe(false);
    expect(parseReport({ ...good, cpe: "cpe:2.3:a:vendor:app:1" }).ok).toBe(false);
    expect(parseReport({ ...good, reporter: "x".repeat(101) }).ok).toBe(false);
    expect(parseReport({ ...good, note: "x".repeat(1001) }).ok).toBe(false);
    expect(parseReport([good]).ok).toBe(false);
  });
  it("reads device parts safely", () => {
    expect(deviceOf("a:b:c")).toBeNull();
    expect(deviceOf("vendor:pro duct")).toBeNull();
  });
});

describe("verdict", () => {
  const r = { cve: "CVE-2024-12345", vendor: "tp-link", product: "archer_c7", submittedAt: "2026-12-01T00:00:00Z" };
  const cve = (criteria: string, vulnerable = true): NvdCve => ({ id: r.cve, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable, criteria }] }] }] });
  const now = new Date("2026-12-05T00:00:00Z");
  it("verifies only when NVD lists the device as vulnerable", () => {
    expect(verdict(r, cve("cpe:2.3:o:tp-link:archer_c7_firmware:*"), now).status).toBe("verified");
    expect(verdict(r, cve("cpe:2.3:o:tp-link:archer_c7_firmware:*", false), now).status).toBe("mismatch");
    expect(verdict(r, cve("cpe:2.3:o:netgear:r7000_firmware:*"), now).status).toBe("mismatch");
  });
  it("waits for NVD, then closes the report as unconfirmed", () => {
    expect(verdict(r, null, now).status).toBe("pending");
    expect(verdict(r, { id: r.cve }, now).status).toBe("pending");
    expect(verdict(r, null, new Date("2026-12-20T00:00:00Z")).status).toBe("unconfirmed");
  });
  it("treats a rejected CVE as a mismatch", () => {
    expect(verdict(r, { id: r.cve, vulnStatus: "Rejected" }, now).status).toBe("mismatch");
  });
});

// ── Worker routes against an in-memory D1 and KV ───────────────────────────

type Row = Record<string, unknown>;
const memoryEnv = (adminKey?: string): Env & { rows: Row[] } => {
  const rows: Row[] = [];
  const kv = new Map<string, string>();
  const stmt = (sql: string, args: unknown[] = []) => ({
    bind: (...v: unknown[]) => stmt(sql, v),
    first: async <T>() => {
      if (sql.includes("WHERE cve = ?")) return (rows.find((r) => r.cve === args[0] && r.vendor === args[1] && r.product === args[2] && r.reporter === args[3]) ?? null) as T | null;
      if (sql.includes("WHERE id = ?")) return (rows.find((r) => r.id === args[0]) ?? null) as T | null;
      return null;
    },
    all: async <T>() => ({ results: rows.filter((r) => r.status === (sql.includes("'pending'") ? "pending" : args[0])) as T[] }),
    run: async () => {
      if (sql.startsWith("INSERT")) {
        const [id, cve, vendor, product, source_url, reporter, reporter_url, note, submitted_at] = args;
        rows.push({ id, cve, vendor, product, source_url, reporter, reporter_url, note, status: "pending", kev: 0, submitted_at, checked_at: null, reason: null });
      } else if (sql.startsWith("UPDATE")) {
        const row = rows.find((r) => r.id === args[4]);
        if (row) Object.assign(row, { status: args[0], reason: args[1], kev: args[2], checked_at: args[3] });
      }
      return {};
    },
  });
  return {
    rows,
    idarti_db: { prepare: (sql: string) => stmt(sql) },
    IOT_DISCLOSURES: { get: async (k) => kv.get(k) ?? null, put: async (k, v) => void kv.set(k, v) },
    IOT_ADMIN_KEY: adminKey,
  };
};
const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  new Request(`https://idarti.com/api/iot${path}`, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.9", ...headers }, body: JSON.stringify(body) });

describe("worker", () => {
  it("stores a report as pending, and a duplicate returns the first one", async () => {
    const env = memoryEnv();
    const res = await worker.fetch(post("/report", good), env);
    expect(res.status).toBe(201);
    const { report } = (await res.json()) as { report: { id: string; status: string } };
    expect(report.status).toBe("pending");
    const dup = (await (await worker.fetch(post("/report", good), env)).json()) as { duplicate: boolean; report: { id: string } };
    expect(dup.duplicate).toBe(true);
    expect(dup.report.id).toBe(report.id);
    const one = await worker.fetch(new Request(`https://idarti.com/api/iot/report/${report.id}`), env);
    expect(one.status).toBe(200);
  });
  it("old disclosure posts without a CVE are refused, and nothing is stored", async () => {
    const env = memoryEnv();
    const res = await worker.fetch(post("/disclosure", { manufacturer: "Hikvision", model: "X", severity: "CRITICAL", vulnerability_type: "rce" }), env);
    expect(res.status).toBe(400);
    expect(env.rows.length).toBe(0);
  });
  it("refuses an oversized body with 413", async () => {
    const res = await worker.fetch(post("/report", { ...good, note: "x".repeat(9_000) }), memoryEnv());
    expect(res.status).toBe(413);
  });
  it("limits reports per IP per day", async () => {
    const env = memoryEnv();
    for (let i = 0; i < 30; i++) expect((await worker.fetch(post("/report", { ...good, cve: `CVE-2024-${10000 + i}` }), env)).status).toBe(201);
    expect((await worker.fetch(post("/report", { ...good, cve: "CVE-2024-99999" }), env)).status).toBe(429);
  });
  it("needs the admin key for /update, and retired endpoints answer 410", async () => {
    expect((await worker.fetch(post("/update", {}), memoryEnv("k".repeat(32)))).status).toBe(401);
    expect((await worker.fetch(post("/update", {}, { "x-api-key": "wrong" }), memoryEnv())).status).toBe(401);
    expect((await worker.fetch(new Request("https://idarti.com/api/iot/rankings"), memoryEnv())).status).toBe(410);
  });
  it("the daily check marks NVD-confirmed reports verified and flags KEV", async () => {
    const env = memoryEnv();
    await worker.fetch(post("/report", good), env);
    const original = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.includes("cisa.gov")) return Response.json({ vulnerabilities: [{ cveID: "CVE-2024-12345" }] });
      return Response.json({ vulnerabilities: [{ cve: { id: "CVE-2024-12345", configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: good.cpe }] }] }] } }] });
    }) as typeof fetch;
    try {
      expect(await checkPending(env)).toEqual({ checked: 1, verified: 1, errors: 0 });
    } finally {
      globalThis.fetch = original;
    }
    expect(env.rows[0]).toMatchObject({ status: "verified", kev: 1 });
  });
});

describe("abuse limits", () => {
  it("a second reporter files its own report; a public report shows no note and marks links unverified", async () => {
    const env = memoryEnv();
    await worker.fetch(post("/report", { ...good, note: "first" }), env);
    const res = await worker.fetch(post("/report", { ...good, reporter: "other-bot" }), env);
    expect(res.status).toBe(201);
    expect(env.rows.length).toBe(2);
    const { report } = (await res.json()) as { report: Record<string, unknown> };
    expect(report.note).toBeUndefined();
    expect(report.reporter_links_unverified).toEqual({ source_url: good.source_url, reporter_url: null });
  });
  it("trusts x-client-ip only on requests without cf-connecting-ip", () => {
    const h = (headers: Record<string, string>) => callerBucket(new Request("https://idarti.com/api/iot/report", { headers }));
    expect(h({ "cf-connecting-ip": "203.0.113.9", "x-client-ip": "198.51.100.1" }).bucket).toBe("ip:203.0.113.9");
    expect(h({ "x-client-ip": "198.51.100.1" }).bucket).toBe("ip:198.51.100.1");
    expect(h({ "x-client-ip": "not an ip; drop" }).bucket).toBe("service");
    expect(h({}).bucket).toBe("service");
  });
  it("duplicate lookups count against the limit", async () => {
    const env = memoryEnv();
    for (let i = 0; i < 30; i++) await worker.fetch(post("/report", good), env);
    expect((await worker.fetch(post("/report", good), env)).status).toBe(429);
  });
});
