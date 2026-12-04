import { describe, expect, test } from "bun:test";
import {
  canonical, decay, grade, leafHash, merkleProof, merkleRoot, scoreDevice, scoreSnapshot, scoreVuln, sha256, verifyProof,
  type DeviceInput, type Snapshot, type VulnInput,
} from "./index";

const AS_OF = "2026-12-04T00:00:00Z";
const v = (o: Partial<VulnInput>): VulnInput => ({
  id: "CVE-2026-0001", published: "2026-11-30T00:00:00Z", severity: "HIGH", cvss: 7.5, cvssVersion: "3.1", kev: false, kevAdded: null, ...o,
});
const dev = (id: string, vulns: VulnInput[]): DeviceInput => ({ id, vendor: id.split(":")[0] ?? "", product: id.split(":")[1] ?? "", category: "router", vulns });

describe("decay", () => {
  test("edges", () => {
    expect(decay(0)).toBe(1);
    expect(decay(90)).toBe(1);
    expect(decay(365)).toBeCloseTo(0.5, 10);
    expect(decay(1095)).toBeCloseTo(0.2, 10);
    expect(decay(5000)).toBe(0.2);
    expect(decay(227.5)).toBeCloseTo(0.75, 10);
  });
});

describe("score", () => {
  test("no vulnerabilities scores 100, grade A", () => {
    const s = scoreDevice(dev("acme:r1", []), AS_OF);
    expect([s.score, s.grade, s.penalty]).toEqual([100, "A", 0]);
    expect(s.notScored).toContain("patch responsiveness");
  });
  test("KEV doubles the weight", () => {
    expect(scoreVuln(v({ kev: true }), AS_OF).penalty).toBe(14);
    expect(scoreVuln(v({}), AS_OF).penalty).toBe(7);
  });
  test("unknown severity weighs nothing but is counted", () => {
    const s = scoreDevice(dev("acme:r1", [v({ severity: null, cvss: null })]), AS_OF);
    expect([s.score, s.vulnCount, s.bySeverity.NONE]).toEqual([100, 1, 1]);
  });
  test("exponential keeps the ordering where 100 - P would clamp to 0", () => {
    const many = (n: number) => Array.from({ length: n }, (_, i) => v({ id: `CVE-2026-${i}`, severity: "CRITICAL" }));
    const a = scoreDevice(dev("a:x", many(10)), AS_OF).score;   // P = 120
    const b = scoreDevice(dev("b:x", many(20)), AS_OF).score;   // P = 240
    expect(a).toBe(5);
    expect(b).toBe(0);
    expect(scoreDevice(dev("c:x", many(3)), AS_OF).score).toBe(41); // P = 36 -> 100*e^-0.9
  });
  test("grades", () => {
    expect([grade(85), grade(84), grade(55), grade(24)]).toEqual(["A", "B", "C", "F"]);
  });
});

describe("canonical form and hashes", () => {
  test("key order does not change the bytes", () => {
    expect(canonical({ b: 1, a: { d: [1, { z: 0, y: 1 }], c: null } })).toBe('{"a":{"c":null,"d":[1,{"y":1,"z":0}]},"b":1}');
  });
  test("sha256 known vector", async () => {
    expect(await sha256("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});

describe("merkle", () => {
  test("every leaf proves against the root, including an odd carried leaf", async () => {
    const leaves = await Promise.all(["a", "b", "c", "d", "e"].map((id) => leafHash({ id, score: 50, penalty: 1, formula: "0.1", asOf: AS_OF })));
    const root = await merkleRoot(leaves);
    for (let i = 0; i < leaves.length; i++) expect(await verifyProof(leaves[i] as string, await merkleProof(leaves, i), root)).toBe(true);
    expect(await verifyProof(leaves[0] as string, await merkleProof(leaves, 1), root)).toBe(false);
  });
  test("nodes are domain-separated from plain hashes of their children", async () => {
    const leaves = await Promise.all(["a", "b"].map((id) => leafHash({ id, score: 1, penalty: 0, formula: "0.1", asOf: AS_OF })));
    const bytes = Uint8Array.from(((leaves[0] as string) + (leaves[1] as string)).match(/../g) ?? [], (x) => parseInt(x, 16));
    expect(await merkleRoot(leaves)).not.toBe(await sha256(bytes));
    expect(await merkleRoot([leaves[0] as string])).toBe(leaves[0] as string);
  });
});

describe("snapshot", () => {
  test("device order in the input does not change hash or root", async () => {
    const snap: Snapshot = { formula: "0.1", asOf: AS_OF, sources: [{ name: "NVD", url: "https://nvd.nist.gov", fetched: AS_OF }],
      devices: [dev("b:x", [v({})]), dev("a:y", [v({ kev: true })])] };
    const one = await scoreSnapshot(snap);
    const two = await scoreSnapshot({ ...snap, devices: [...snap.devices].reverse() });
    expect(two.root).toBe(one.root);
    expect(two.inputHash).toBe(one.inputHash);
    expect(one.scores.map((s) => s.id)).toEqual(["a:y", "b:x"]);
  });
});
