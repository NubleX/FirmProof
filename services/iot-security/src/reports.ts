/**
 * Report intake for security bots and researchers: a report names a published CVE, the device it affects (an NVD
 * CPE or a FirmProof device id) and a source URL. A report never changes a score by itself. The daily run checks it
 * against NVD and the CISA KEV catalog; only what NVD confirms is marked verified, and the ledger's own snapshot
 * build (services/cve-oracle) is what scores it. Unpublished vulnerabilities go to coordinated disclosure instead.
 */

export const LEDGER = "https://iot.idarti.com";
export const DISCLOSURE = "Unpublished vulnerability without a CVE: do not send details here. Write to info@idarti.com for coordinated disclosure (SECURITY.md in https://github.com/NubleX/FirmProof).";
export const MAX_BODY_BYTES = 8_000;
export const MAX_NOTE = 1_000;
/** Pending reports that NVD has not confirmed after this many days are closed as unconfirmed. */
export const PENDING_DAYS = 14;

export type ReportStatus = "pending" | "verified" | "mismatch" | "unconfirmed";

export interface ReportInput {
  cve: string;
  vendor: string;
  product: string;
  sourceUrl: string;
  reporter: string;
  reporterUrl: string | null;
  note: string | null;
}

export interface Report extends ReportInput {
  id: string;
  status: ReportStatus;
  kev: boolean;
  submittedAt: string;
  checkedAt: string | null;
  reason: string | null;
}

export type Parsed = { ok: true; value: ReportInput } | { ok: false; error: string };

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
const PART_RE = /^[a-z0-9][a-z0-9._\-]{0,79}$/;

const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);

const httpsUrl = (v: unknown): string | null => {
  const s = str(v);
  if (!s || s.length > 500) return null;
  try {
    const u = new URL(s);
    return u.protocol === "https:" ? u.toString() : null;
  } catch {
    return null;
  }
};

/** "cpe:2.3:o:tp-link:archer_c7_firmware:*:..." or "tp-link:archer_c7" -> vendor and product, as the ledger names them. */
export const deviceOf = (v: unknown): { vendor: string; product: string } | null => {
  const s = str(v)?.toLowerCase();
  if (!s) return null;
  let vendor: string | undefined;
  let product: string | undefined;
  if (s.startsWith("cpe:2.3:")) {
    const p = s.split(":");
    if (p[2] !== "o" && p[2] !== "h") return null;
    [vendor, product] = [p[3], p[4]];
  } else {
    [vendor, product] = s.split(":");
    if (s.split(":").length !== 2) return null;
  }
  product = product?.replace(/_firmware$/, "");
  if (!vendor || !product || !PART_RE.test(vendor) || !PART_RE.test(product)) return null;
  return { vendor, product };
};

export const parseReport = (body: unknown): Parsed => {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { ok: false, error: "send a JSON object" };
  const b = body as Record<string, unknown>;
  const cve = str(b.cve)?.toUpperCase() ?? null;
  if (!cve) return { ok: false, error: `cve is required (e.g. CVE-2024-12345). ${DISCLOSURE}` };
  if (!CVE_RE.test(cve)) return { ok: false, error: "cve must look like CVE-2024-12345" };
  const device = deviceOf(b.cpe ?? b.device);
  if (!device) return { ok: false, error: "device is required: an NVD CPE (cpe:2.3:o:vendor:product_firmware:...) or a ledger id (vendor:product)" };
  const sourceUrl = httpsUrl(b.source_url);
  if (!sourceUrl) return { ok: false, error: "source_url is required: an https link to the advisory, NVD entry or write-up" };
  const reporter = str(b.reporter);
  if (!reporter || reporter.length > 100) return { ok: false, error: "reporter is required: the bot or researcher name (max 100 characters)" };
  const reporterUrl = b.reporter_url === undefined || b.reporter_url === null ? null : httpsUrl(b.reporter_url);
  if (b.reporter_url != null && !reporterUrl) return { ok: false, error: "reporter_url must be an https URL" };
  const note = str(b.note);
  if (note && note.length > MAX_NOTE) return { ok: false, error: `note is limited to ${MAX_NOTE} characters` };
  return { ok: true, value: { cve, ...device, sourceUrl, reporter, reporterUrl, note } };
};

// ── verification against NVD ───────────────────────────────────────────────

interface CpeMatch { vulnerable: boolean; criteria: string }
export interface NvdCve {
  id: string;
  vulnStatus?: string;
  configurations?: { nodes: { cpeMatch?: CpeMatch[] }[] }[];
}

export interface Verdict { status: ReportStatus; reason: string | null }

/** Decide a report from the NVD record (null: NVD has no such CVE yet). */
export const verdict = (r: Pick<Report, "cve" | "vendor" | "product" | "submittedAt">, cve: NvdCve | null, now: Date): Verdict => {
  if (!cve) {
    const ageDays = (now.getTime() - Date.parse(r.submittedAt)) / 86_400_000;
    return ageDays >= PENDING_DAYS
      ? { status: "unconfirmed", reason: `NVD did not list ${r.cve} within ${PENDING_DAYS} days` }
      : { status: "pending", reason: "not in NVD yet" };
  }
  if (cve.vulnStatus === "Rejected") return { status: "mismatch", reason: "NVD marks this CVE as rejected" };
  for (const cfg of cve.configurations ?? []) for (const node of cfg.nodes) for (const m of node.cpeMatch ?? []) {
    if (!m.vulnerable) continue;
    const d = deviceOf(m.criteria);
    if (d && d.vendor === r.vendor && d.product === r.product) return { status: "verified", reason: null };
  }
  if (!cve.configurations?.length) {
    const ageDays = (now.getTime() - Date.parse(r.submittedAt)) / 86_400_000;
    return ageDays >= PENDING_DAYS
      ? { status: "unconfirmed", reason: `NVD has not analysed ${r.cve} within ${PENDING_DAYS} days` }
      : { status: "pending", reason: "NVD has not listed affected products yet" };
  }
  return { status: "mismatch", reason: `NVD does not list ${r.vendor}:${r.product} as vulnerable to ${r.cve}` };
};

export const newReportId = (now: Date, random: Uint8Array): string =>
  `FPR-${now.getUTCFullYear()}-${[...random].map((b) => b.toString(16).padStart(2, "0")).join("")}`;

/** Public shape of a report: no IP, no note. Verification covers the CVE and device only, never the reporter's links. */
export const publicReport = (r: Report): Record<string, unknown> => ({
  id: r.id, status: r.status, cve: r.cve, device: `${r.vendor}:${r.product}`,
  reporter: r.reporter, reporter_links_unverified: { source_url: r.sourceUrl, reporter_url: r.reporterUrl }, kev: r.kev,
  submitted_at: r.submittedAt, checked_at: r.checkedAt, reason: r.reason,
  nvd: `https://nvd.nist.gov/vuln/detail/${r.cve}`, status_url: `https://idarti.com/api/iot/report/${r.id}`,
});
