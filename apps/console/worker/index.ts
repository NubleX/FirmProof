/**
 * iot.idarti.com Worker: answers /mcp (and its GET description) and hands every other path to the static assets.
 * The MCP tools read the published snapshot through the ASSETS binding, never over the network.
 */
import { handleMcp, PROVIDER, SITE, TOOLS, type ConsoleData, type DataSource, type SnapshotData } from "./mcp";

interface Assets { fetch(input: Request | string): Promise<Response> }
interface Service { fetch(input: Request): Promise<Response> }
interface Env { ASSETS: Assets; IOT_SECURITY?: Service }

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, accept, mcp-protocol-version, mcp-session-id",
};
const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json; charset=utf-8", "x-provided-by": "FirmProof by ID ArtCraft (idarti.com)", ...CORS } });

// Parsed snapshot files per isolate, refreshed after 10 minutes (snapshots change at most daily).
const cache = new Map<string, { at: number; value: unknown }>();
const TTL = 600_000;

const dataSource = (env: Env, origin: string, clientIp: string | null): DataSource => {
  const load = async <T>(path: string): Promise<T> => {
    const hit = cache.get(path);
    if (hit && Date.now() - hit.at < TTL) return hit.value as T;
    const res = await env.ASSETS.fetch(new Request(`${origin}${path}`));
    if (!res.ok) throw new Error(`${path}: ${res.status}`);
    const value = (await res.json()) as T;
    cache.set(path, { at: Date.now(), value });
    return value;
  };
  const intake = env.IOT_SECURITY;
  return {
    console: () => load<ConsoleData>("/data/console.json"),
    snapshot: () => load<SnapshotData>("/data/snapshot.json"),
    ...(intake ? {
      report: async (body: Record<string, unknown>) => {
        const res = await intake.fetch(new Request("https://idarti.com/api/iot/report", { method: "POST", headers: { "content-type": "application/json", ...(clientIp ? { "x-client-ip": clientIp } : {}) }, body: JSON.stringify(body) }));
        return { status: res.status, body: await res.json().catch(() => null) };
      },
    } : {}),
  };
};

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== "/mcp") return env.ASSETS.fetch(req);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    // An MCP client asks here for a message stream; there is none, and after a 200 it would ask again every second.
    if (req.method === "GET" && (req.headers.get("accept") ?? "").toLowerCase().includes("text/event-stream")) {
      return new Response("method not allowed", { status: 405, headers: { ...CORS, allow: "POST, OPTIONS" } });
    }
    if (req.method === "GET") {
      return json({ name: "FirmProof MCP server", by: "ID ArtCraft", transport: "Streamable HTTP, JSON responses: POST one JSON-RPC message to this URL",
        endpoint: `${SITE}/mcp`, tools: TOOLS.map((t) => ({ name: t.name, title: t.title })), provider: PROVIDER });
    }
    if (req.method !== "POST") return json({ error: "use POST" }, 405);
    if (Number(req.headers.get("content-length") ?? "0") > 64_000) return json({ error: "request too large" }, 413);
    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }, 400);
    }
    try {
      const out = await handleMcp(body, dataSource(env, url.origin, req.headers.get("cf-connecting-ip")));
      return out === null ? new Response(null, { status: 202, headers: CORS }) : json(out);
    } catch (e) {
      return json({ jsonrpc: "2.0", id: null, error: { code: -32603, message: e instanceof Error ? e.message : "internal error" } }, 500);
    }
  },
};
