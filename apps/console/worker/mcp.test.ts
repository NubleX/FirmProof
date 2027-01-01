import { describe, expect, test } from "bun:test";
import worker from "./index";
import { handleMcp, searchDevices, type ConsoleData, type ConsoleDevice, type DataSource } from "./mcp";

const dev = (o: Partial<ConsoleDevice>): ConsoleDevice => ({
  id: "tp-link:archer_c7", vendor: "TP-Link", product: "archer_c7", category: "router", cb: "model rule", score: 40, grade: "D",
  vulns: 3, kev: 1, sev: { LOW: 0, MEDIUM: 1, HIGH: 1, CRITICAL: 1, NONE: 0 }, latest: "2026-01-02",
  cves: [["CVE-2026-0001", "CRITICAL", 1, "2026-01-02"]], ...o,
});
const CONSOLE: ConsoleData = { asOf: "2026-12-04T00:00:00Z", formula: "0.1", inputHash: "aa", root: "bb", sources: [], devices: [
  dev({}), dev({ id: "tp-link:archer_c7_v2", product: "archer_c7_v2", score: 80, grade: "B", kev: 0 }),
  dev({ id: "hikvision:ds-2cd2142", vendor: "Hikvision", product: "ds-2cd2142", category: "camera", score: 10, grade: "F", kev: 3 }),
] };
const data: DataSource = {
  console: async () => CONSOLE,
  snapshot: async () => ({ devices: [{ id: "tp-link:archer_c7", vulns: [
    { id: "CVE-2026-0001", published: "2026-01-02T00:00:00Z", severity: "CRITICAL", cvss: 9.8, kev: true, kevAdded: "2026-02-01" },
    { id: "CVE-2025-0009", published: "2025-03-01T00:00:00Z", severity: "HIGH", cvss: 8.1, kev: false, kevAdded: null }] }] }),
};
const call = async (name: string, args: Record<string, unknown> = {}) =>
  ((await handleMcp({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, data)) as { result: { structuredContent: Record<string, unknown>; isError: boolean } }).result;

describe("FirmProof MCP", () => {
  test("initialize is signed as ID ArtCraft", async () => {
    const r = (await handleMcp({ jsonrpc: "2.0", id: 1, method: "initialize" }, data)) as { result: { serverInfo: { title: string } } };
    expect(r.result.serverInfo.title).toBe("FirmProof by ID ArtCraft");
  });
  test("search needs every word and ranks the exact model first", () => {
    expect(searchDevices(CONSOLE.devices, "archer c7").map((d) => d.id)).toEqual(["tp-link:archer_c7", "tp-link:archer_c7_v2"]);
    expect(searchDevices(CONSOLE.devices, "hikvision", "router")).toEqual([]);
  });
  test("every result carries the provider block", async () => {
    for (const [n, a] of [["device_search", { query: "archer" }], ["vendor_summary", { vendor: "tp-link" }], ["exploited_devices", {}], ["firmproof_about", {}]] as const) {
      expect((await call(n, a)).structuredContent.provider).toMatchObject({ by: "ID ArtCraft", url: "https://iot.idarti.com", operator: "https://idarti.com" });
    }
  });
  test("device_score falls back to the full snapshot for long CVE lists and links a dispute", async () => {
    const r = await call("device_score", { id: "tp-link:archer_c7", cves: 50 });
    expect((r.structuredContent.cveList as { cve: string }[]).map((c) => c.cve)).toEqual(["CVE-2026-0001", "CVE-2025-0009"]);
    expect(String(r.structuredContent.dispute)).toContain("mailto:info@idarti.com");
    expect((await call("device_score", { id: "nope:x" })).isError).toBe(true);
  });
  test("cve_devices maps a CVE back to models", async () => {
    const r = await call("cve_devices", { cve: "cve-2026-0001" });
    expect((r.structuredContent.devices as { id: string }[]).map((d) => d.id)).toEqual(["tp-link:archer_c7"]);
    expect(r.structuredContent.activelyExploited).toBe(true);
    expect((await call("cve_devices", { cve: "bad" })).isError).toBe(true);
  });
  test("exploited_devices orders by exploited count", async () => {
    const r = await call("exploited_devices", {});
    expect((r.structuredContent.devices as { id: string }[]).map((d) => d.id)).toEqual(["hikvision:ds-2cd2142", "tp-link:archer_c7"]);
  });
});

describe("submit_report", () => {
  const args = { cve: "CVE-2024-12345", device: "tp-link:archer_c7", source_url: "https://example.org/a", reporter: "bot", extra: "dropped" };
  test("forwards only the known fields and relays the intake answer", async () => {
    let sent: Record<string, unknown> = {};
    const withIntake: DataSource = { ...data, report: async (b) => { sent = b; return { status: 201, body: { report: { id: "FPR-1", status: "pending" } } }; } };
    const r = ((await handleMcp({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "submit_report", arguments: args } }, withIntake)) as { result: { structuredContent: Record<string, unknown>; isError: boolean } }).result;
    expect(sent).toEqual({ cve: "CVE-2024-12345", device: "tp-link:archer_c7", source_url: "https://example.org/a", reporter: "bot" });
    expect(r.isError).toBe(false);
    expect(r.structuredContent.report).toEqual({ id: "FPR-1", status: "pending" });
  });
  test("an intake refusal is an error result, and no binding points to the HTTP intake", async () => {
    const refusing: DataSource = { ...data, report: async () => ({ status: 400, body: { error: "cve must look like CVE-2024-12345" } }) };
    const r = ((await handleMcp({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "submit_report", arguments: args } }, refusing)) as { result: { isError: boolean } }).result;
    expect(r.isError).toBe(true);
    const none = await call("submit_report", args);
    expect(none.isError).toBe(true);
    expect(String(none.structuredContent.error)).toContain("idarti.com/api/iot/report");
  });
});

describe("the MCP address", () => {
  test("GET describes the server, but a client that wants a stream gets 405", async () => {
    const get = (accept: string): Promise<Response> => worker.fetch(new Request("https://iot.idarti.com/mcp", { headers: { accept } }), { ASSETS: { fetch: async () => new Response("site") } });
    expect(((await (await get("*/*")).json()) as { name: string }).name).toBe("FirmProof MCP server");
    const res = await get("text/event-stream");
    expect([res.status, res.headers.get("allow")]).toEqual([405, "POST, OPTIONS"]);
  });
  test("only submit_report says that it writes", async () => {
    const r = (await handleMcp({ jsonrpc: "2.0", id: 1, method: "tools/list" }, data)) as { result: { tools: { name: string; annotations: { readOnlyHint: boolean } }[] } };
    expect(r.result.tools.filter((t) => !t.annotations.readOnlyHint).map((t) => t.name)).toEqual(["submit_report"]);
  });
});
