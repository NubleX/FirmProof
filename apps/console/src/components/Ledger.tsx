import { useEffect, useMemo, useState } from 'react';

/** One device row of /data/console.json, written by services/cve-oracle. */
interface LedgerDevice {
  id: string;
  vendor: string;
  product: string;
  category: string;
  cb?: string;
  score: number;
  grade: string;
  vulns: number;
  kev: number;
  sev: Record<'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'NONE', number>;
  latest: string | null;
  cves: [string, string, number, string][];
}

interface LedgerData {
  asOf: string;
  formula: string;
  inputHash: string;
  root: string;
  sources: { name: string; url: string; fetched: string }[];
  devices: LedgerDevice[];
}

const gradeColor = (g: string): string =>
  g === 'A' || g === 'B' ? 'text-green-400' : g === 'C' ? 'text-yellow-400' : g === 'D' ? 'text-orange-400' : 'text-red-400';

const PAGE = 50;

export function Ledger() {
  const [data, setData] = useState<LedgerData | null>(null);
  const [failed, setFailed] = useState(false);
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('all');
  const [order, setOrder] = useState<'worst' | 'best' | 'exploited'>('worst');
  const [shown, setShown] = useState(PAGE);
  const [open, setOpen] = useState<string | null>(null);

  // Deep link from MCP results and other sites: iot.idarti.com/#d=<vendor:model>
  useEffect(() => {
    const m = /^#d=(.+)$/.exec(window.location.hash);
    if (!m?.[1]) return;
    const id = decodeURIComponent(m[1]);
    setQ(id.split(':').slice(1).join(':').replace(/_/g, ' '));
    setOpen(id);
  }, []);

  useEffect(() => {
    fetch('/data/console.json')
      .then((r) => (r.ok ? (r.json() as Promise<LedgerData>) : Promise.reject(new Error(String(r.status)))))
      .then(setData)
      .catch(() => setFailed(true));
  }, []);

  const rows = useMemo(() => {
    if (!data) return [];
    const needle = q.trim().toLowerCase();
    const list = data.devices.filter(
      (d) => (category === 'all' || d.category === category) && (!needle || `${d.vendor} ${d.product}`.toLowerCase().includes(needle)),
    );
    const by = {
      worst: (a: LedgerDevice, b: LedgerDevice) => a.score - b.score || b.vulns - a.vulns,
      best: (a: LedgerDevice, b: LedgerDevice) => b.score - a.score || a.vulns - b.vulns,
      exploited: (a: LedgerDevice, b: LedgerDevice) => b.kev - a.kev || a.score - b.score,
    }[order];
    return [...list].sort(by);
  }, [data, q, category, order]);

  if (failed) return <p className="text-gray-400">The ledger snapshot could not be loaded.</p>;
  if (!data) return <p className="text-gray-400">Loading the ledger snapshot...</p>;

  const kevDevices = data.devices.filter((d) => d.kev > 0).length;
  const catCount = new Map<string, number>();
  for (const d of data.devices) catCount.set(d.category, (catCount.get(d.category) ?? 0) + 1);
  const categories = [...catCount].sort((x, y) => y[1] - x[1]);

  return (
    <div>
      <div className="mb-4 mt-12">
        <h3 className="mb-2 text-2xl font-bold text-white">Device security ledger</h3>
        <p className="text-sm text-gray-400">
          {data.devices.length.toLocaleString('en')} connected device models (routers, cameras, recorders, switches and more) from NVD and the CVE Program, scored with the published FirmProof formula
          v{data.formula}. {kevDevices.toLocaleString('en')} have at least one actively exploited vulnerability (CISA KEV). Snapshot of{' '}
          {data.asOf.slice(0, 10)}.
        </p>
        <p className="mt-1 text-sm text-gray-400">
          The score measures exposure from <b>known</b> vulnerabilities. A high score with few CVEs can also mean nobody has studied the
          device yet; it is not a statement that the device is secure. Vendors that disclose openly publish more CVEs and so score lower
          than vendors that stay quiet, until patch speed enters the formula. Categories come from each vendor's model naming; models
          marked "vendor default" were not matched by a rule.
        </p>
      </div>

      <div className="mb-3 flex flex-wrap gap-2 text-sm">
        <input
          type="search"
          value={q}
          onChange={(e) => { setQ(e.target.value); setShown(PAGE); }}
          placeholder="Vendor or model, e.g. archer"
          aria-label="Search devices"
          className="min-w-0 flex-1 rounded border border-gray-700 bg-black/40 px-3 py-2 text-white"
        />
        <select value={category} onChange={(e) => { setCategory(e.target.value); setShown(PAGE); }} aria-label="Category"
          className="rounded border border-gray-700 bg-black/40 px-2 py-2 text-white">
          <option value="all">All categories</option>
          {categories.map(([c, n]) => <option key={c} value={c}>{c} ({n})</option>)}
        </select>
        <select value={order} onChange={(e) => setOrder(e.target.value as typeof order)} aria-label="Order"
          className="rounded border border-gray-700 bg-black/40 px-2 py-2 text-white">
          <option value="worst">Lowest score first</option>
          <option value="best">Highest score first</option>
          <option value="exploited">Most exploited first</option>
        </select>
      </div>

      <div className="overflow-x-auto rounded-xl border border-gray-700 bg-black/40">
        <table className="w-full min-w-[640px] text-sm">
          <thead className="bg-gray-900 text-left text-xs text-gray-400">
            <tr>
              <th className="px-3 py-2">Device</th>
              <th className="px-3 py-2 text-center">Score</th>
              <th className="px-3 py-2 text-center">Grade</th>
              <th className="px-3 py-2 text-center">CVEs</th>
              <th className="px-3 py-2 text-center">Exploited</th>
              <th className="px-3 py-2 text-center">Newest CVE</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, shown).map((d) => (
              <DeviceRow key={d.id} d={d} open={open === d.id} onToggle={() => setOpen(open === d.id ? null : d.id)} />
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <p className="px-4 py-8 text-center text-gray-400">No device matches.</p>}
      </div>
      {rows.length > shown && (
        <button type="button" onClick={() => setShown(shown + PAGE * 4)} className="mt-3 rounded border border-gray-700 px-3 py-2 text-sm text-white">
          Show more ({(rows.length - shown).toLocaleString('en')} left)
        </button>
      )}

      <Method data={data} />
    </div>
  );
}

function DeviceRow({ d, open, onToggle }: { d: LedgerDevice; open: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="cursor-pointer border-t border-gray-800 hover:bg-gray-800/50" onClick={onToggle}>
        <td className="px-3 py-2">
          <button type="button" className="text-left" aria-expanded={open}>
            <span className="font-semibold text-white">{d.vendor} {d.product}</span>
            <span className="ml-2 text-xs text-gray-500" title={d.cb ? `category: ${d.cb}` : undefined}>{d.category}{d.cb === 'vendor default' ? '*' : ''}</span>
          </button>
        </td>
        <td className={`px-3 py-2 text-center text-lg font-bold ${gradeColor(d.grade)}`}>{d.score}</td>
        <td className={`px-3 py-2 text-center font-bold ${gradeColor(d.grade)}`}>{d.grade}</td>
        <td className="px-3 py-2 text-center text-white">{d.vulns}</td>
        <td className={`px-3 py-2 text-center ${d.kev ? 'font-bold text-red-400' : 'text-gray-500'}`}>{d.kev}</td>
        <td className="px-3 py-2 text-center text-xs text-gray-400">{d.latest ?? '-'}</td>
      </tr>
      {open && (
        <tr className="border-t border-gray-800 bg-black/30">
          <td colSpan={6} className="px-3 py-3 text-xs text-gray-300">
            <p className="mb-2">
              Critical {d.sev.CRITICAL} | High {d.sev.HIGH} | Medium {d.sev.MEDIUM} | Low {d.sev.LOW}
              {d.sev.NONE ? ` | no CVSS yet ${d.sev.NONE}` : ''}. Not yet scored: patch responsiveness, update cadence, certifications,
              vendor reputation.
            </p>
            <ul className="grid gap-1 sm:grid-cols-2">
              {d.cves.map(([id, sev, kev, date]) => (
                <li key={id}>
                  <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noopener">{id}</a>{' '}
                  <span className="text-gray-500">{date} {sev || 'no CVSS'}</span>
                  {kev ? <span className="ml-1 font-bold text-red-400">exploited</span> : null}
                </li>
              ))}
            </ul>
            {d.vulns > d.cves.length && <p className="mt-2 text-gray-500">Newest {d.cves.length} of {d.vulns} shown.</p>}
            <p className="mt-2">
              <a href={`mailto:info@idarti.com?subject=${encodeURIComponent(`FirmProof score dispute: ${d.id}`)}&body=${encodeURIComponent(`Device: ${d.id}\nScore: ${d.score} (${d.grade})\n\nWhat is wrong, with evidence:\n`)}`}>
                Dispute this score or mapping
              </a>{' '}
              <span className="text-gray-500">(info@idarti.com; corrections are fixed at the source and appear in the next snapshot)</span>
            </p>
          </td>
        </tr>
      )}
    </>
  );
}

function Method({ data }: { data: LedgerData }) {
  return (
    <section className="ld-panel mt-6 text-sm" aria-labelledby="method">
      <h3 id="method" className="mb-2 text-lg text-white">How the score works, and how to check it</h3>
      <ul className="mb-3 list-disc space-y-1 pl-5 text-gray-300">
        <li>Each CVE weighs Low 1, Medium 3, High 7, Critical 12 (CVSS base severity), doubled if CISA lists it as actively exploited.</li>
        <li>Older CVEs count less: full weight for 90 days, half at one year, a fifth after three years.</li>
        <li>Score = 100 x e^(-penalty / 40). Grade A from 85, B 70, C 55, D 40, E 25, F below.</li>
        <li>A CVE counts for a model where NVD lists that model's firmware or hardware as vulnerable. Where NVD names no product, as for most new CVEs since 2026, the official CVE record decides. Records that name only a product family are left out, so some CVEs are still missing.</li>
        <li>A high score means few known, recent, exploited vulnerabilities. It does not certify a device: unexamined devices also score high.</li>
        <li>Known limit: vendors that disclose openly publish more CVEs and score lower than vendors that stay quiet. Patch responsiveness, when a source exists, is meant to correct this.</li>
        <li>Category per model from each vendor's naming rules; an asterisk marks a vendor default. PC hardware, phones and desktop software are left out.</li>
        <li>Not scored yet, for lack of a source: patch speed, update cadence, certifications, vendor reputation. They are never guessed.</li>
      </ul>
      <p className="text-gray-400">
        Snapshot {data.asOf}. Input hash <code className="break-all">{data.inputHash}</code>, Merkle root{' '}
        <code className="break-all">{data.root}</code>. Download the <a href="/data/snapshot.json">inputs</a> and{' '}
        <a href="/data/scores.json">scores</a> and recompute them with the open scoring engine (<code>bun src/verify.ts</code> in services/cve-oracle of the{' '}
        <a href="https://github.com/NubleX/FirmProof" target="_blank" rel="noopener">FirmProof repository</a>, Apache-2.0; data CC BY 4.0). Sources:{' '}
        {data.sources.map((s, i) => (
          <span key={s.url}>{i ? ', ' : ''}<a href={s.url} target="_blank" rel="noopener">{s.name}</a></span>
        ))}
        . A score is an analytical aid built from public data, not a certification.
      </p>
    </section>
  );
}
