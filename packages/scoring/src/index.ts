/**
 * FirmProof security score, formula v0.1 (docs/plans/2026-12-04-phase1-registry-and-scores.md).
 * Pure and deterministic: the same snapshot gives the same scores and the same Merkle root on any machine.
 * Uses only Web Crypto, so it runs in Bun, Node 20+, Cloudflare Workers and browsers.
 */

export const FORMULA_VERSION = "0.1";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

/** One vulnerability as the oracle recorded it. Dates are ISO 8601 (UTC). */
export interface VulnInput {
  id: string;            // CVE-YYYY-NNNN
  published: string;     // NVD publication date
  severity: Severity | null;
  cvss: number | null;
  cvssVersion: string | null;
  kev: boolean;          // on CISA Known Exploited Vulnerabilities
  kevAdded: string | null;
}

/** A device model: an NVD CPE vendor/product pair. */
export interface DeviceInput {
  id: string;            // "<vendor>:<product>", lower case as in the CPE
  vendor: string;
  product: string;
  category: string;      // router | camera | ...
  categoryBasis?: string; // "model rule" | "vendor default" (services/cve-oracle/src/classify.ts)
  vulns: VulnInput[];
}

export interface VulnScore {
  id: string;
  weight: number;
  kevFactor: number;
  decay: number;
  penalty: number;
}

export interface DeviceScore {
  id: string;
  score: number;         // 0-100
  grade: Grade;
  penalty: number;
  vulnCount: number;
  kevCount: number;
  bySeverity: Record<Severity | "NONE", number>;
  notScored: readonly string[];
  formula: string;
}

export type Grade = "A" | "B" | "C" | "D" | "E" | "F";

export const SEVERITY_WEIGHT: Readonly<Record<Severity, number>> = { LOW: 1, MEDIUM: 3, HIGH: 7, CRITICAL: 12 };
export const KEV_FACTOR = 2;
export const SCALE = 40;
/** Inputs the published formula names but no source covers yet; shown, never guessed. */
export const NOT_SCORED = ["patch responsiveness", "update cadence", "certifications", "vendor reputation"] as const;

const DAY = 86_400_000;

/** 1.0 up to 90 days, linear to 0.5 at 365 days, linear to 0.2 at 1095 days, 0.2 after. */
export const decay = (ageDays: number): number => {
  if (ageDays <= 90) return 1;
  if (ageDays <= 365) return 1 - 0.5 * ((ageDays - 90) / 275);
  if (ageDays <= 1095) return 0.5 - 0.3 * ((ageDays - 365) / 730);
  return 0.2;
};

export const grade = (score: number): Grade =>
  score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : score >= 25 ? "E" : "F";

const round = (x: number, places: number): number => {
  const f = 10 ** places;
  return Math.round(x * f) / f;
};

/** Unknown severity carries no weight but is counted, so the gap stays visible. */
export const scoreVuln = (v: VulnInput, asOf: string): VulnScore => {
  const weight = v.severity ? SEVERITY_WEIGHT[v.severity] : 0;
  const kevFactor = v.kev ? KEV_FACTOR : 1;
  const age = Math.max(0, (Date.parse(asOf) - Date.parse(v.published)) / DAY);
  const d = round(decay(age), 6);
  return { id: v.id, weight, kevFactor, decay: d, penalty: round(weight * kevFactor * d, 6) };
};

export const scoreDevice = (dev: DeviceInput, asOf: string): DeviceScore => {
  const parts = dev.vulns.map((v) => scoreVuln(v, asOf));
  const penalty = round(parts.reduce((s, p) => s + p.penalty, 0), 6);
  const score = Math.round(100 * Math.exp(-penalty / SCALE));
  const bySeverity: Record<Severity | "NONE", number> = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0, NONE: 0 };
  for (const v of dev.vulns) bySeverity[v.severity ?? "NONE"] += 1;
  return {
    id: dev.id, score, grade: grade(score), penalty, vulnCount: dev.vulns.length,
    kevCount: dev.vulns.filter((v) => v.kev).length, bySeverity, notScored: NOT_SCORED, formula: FORMULA_VERSION,
  };
};

// ── canonical form and hashing ─────────────────────────────────────────────

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

/** JSON with object keys sorted at every level and no whitespace: one byte string per value. */
export const canonical = (value: unknown): string => {
  const norm = (v: unknown): Json => {
    if (v === null || typeof v === "boolean" || typeof v === "string") return v;
    if (typeof v === "number") {
      if (!Number.isFinite(v)) throw new Error("canonical: non-finite number");
      return v;
    }
    if (Array.isArray(v)) return v.map(norm);
    if (typeof v === "object") {
      const out: { [k: string]: Json } = {};
      for (const k of Object.keys(v as object).sort()) {
        const x = (v as Record<string, unknown>)[k];
        if (x !== undefined) out[k] = norm(x);
      }
      return out;
    }
    throw new Error(`canonical: unsupported ${typeof v}`);
  };
  return JSON.stringify(norm(value));
};

const enc = new TextEncoder();
const hex = (b: ArrayBuffer): string => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

export const sha256 = async (data: string | Uint8Array): Promise<string> =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));

// ── Merkle tree over device scores ─────────────────────────────────────────
// Leaf = SHA-256(0x00 || canonical(leaf)), node = SHA-256(0x01 || left || right).
// Domain-separated prefixes stop a leaf from posing as a node; an odd node is carried up unpaired
// (never duplicated), which avoids the duplicate-leaf ambiguity of Bitcoin's tree.

export interface ScoreLeaf { id: string; score: number; penalty: number; formula: string; asOf: string }

export const leafHash = async (leaf: ScoreLeaf): Promise<string> => sha256(new Uint8Array([0, ...enc.encode(canonical(leaf))]));
const nodeHash = async (l: string, r: string): Promise<string> => sha256(new Uint8Array([1, ...unhex(l), ...unhex(r)]));

/** Levels from leaves (index 0) to root. Leaves must already be in canonical order (sorted by id). */
const levels = async (leaves: string[]): Promise<string[][]> => {
  const out = [leaves];
  while ((out[out.length - 1] ?? []).length > 1) {
    const cur = out[out.length - 1] ?? [];
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      const l = cur[i] as string;
      const r = cur[i + 1];
      next.push(r === undefined ? l : await nodeHash(l, r));
    }
    out.push(next);
  }
  return out;
};

export const merkleRoot = async (leafHashes: string[]): Promise<string> => {
  if (leafHashes.length === 0) return await sha256("");
  const lv = await levels(leafHashes);
  return lv[lv.length - 1]?.[0] ?? "";
};

export interface ProofStep { sibling: string; side: "left" | "right" }

export const merkleProof = async (leafHashes: string[], index: number): Promise<ProofStep[]> => {
  const lv = await levels(leafHashes);
  const proof: ProofStep[] = [];
  let i = index;
  for (let d = 0; d < lv.length - 1; d++) {
    const cur = lv[d] ?? [];
    const sib = i % 2 === 0 ? i + 1 : i - 1;
    if (sib < cur.length) proof.push({ sibling: cur[sib] as string, side: i % 2 === 0 ? "right" : "left" });
    i = Math.floor(i / 2);
  }
  return proof;
};

export const verifyProof = async (leaf: string, proof: ProofStep[], root: string): Promise<boolean> => {
  let h = leaf;
  for (const s of proof) h = s.side === "right" ? await nodeHash(h, s.sibling) : await nodeHash(s.sibling, h);
  return h === root;
};

// ── snapshot ───────────────────────────────────────────────────────────────

export interface Snapshot {
  formula: string;
  asOf: string;
  sources: { name: string; url: string; fetched: string }[];
  devices: DeviceInput[];
}

export interface ScoredSnapshot {
  formula: string;
  asOf: string;
  inputHash: string;   // SHA-256 of canonical(snapshot): what was scored
  root: string;        // Merkle root of score leaves: what was concluded
  scores: DeviceScore[];
}

/** Scores every device and commits to inputs and outputs. Devices are ordered by id first. */
export const scoreSnapshot = async (snap: Snapshot): Promise<ScoredSnapshot> => {
  const devices = [...snap.devices].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const scores = devices.map((d) => scoreDevice(d, snap.asOf));
  const leaves = await Promise.all(scores.map((s) =>
    leafHash({ id: s.id, score: s.score, penalty: s.penalty, formula: s.formula, asOf: snap.asOf })));
  return {
    formula: FORMULA_VERSION, asOf: snap.asOf,
    inputHash: await sha256(canonical({ ...snap, devices })),
    root: await merkleRoot(leaves),
    scores,
  };
};
