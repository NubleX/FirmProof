import { IoTSecurity } from '../components/IoTSecurity';

const TITLE = 'IoT Security Console | FirmProof - iot.idarti.com';
const DESCRIPTION =
  'Find devices on your local network, check IoT device security rankings and report vulnerabilities responsibly. Part of FirmProof, the Secure IoT Ledger by ID ArtCraft.';

export function IoTPage() {
  return (
    <>
      {/* React 19 hoists title, meta and link into <head>. */}
      <title>{TITLE}</title>
      <meta name="description" content={DESCRIPTION} />
      <link rel="canonical" href="https://iot.idarti.com/" />
      <meta property="og:title" content={TITLE} />
      <meta property="og:description" content={DESCRIPTION} />
      <meta property="og:url" content="https://iot.idarti.com/" />

      <header className="mb-6 border-b pb-4" style={{ borderColor: 'var(--border-md)' }}>
        <p className="ld-label">FirmProof console</p>
        <h1 className="m-0 text-3xl uppercase tracking-widest" style={{ color: 'var(--gold-lit)', fontWeight: 500 }}>
          Security stack
        </h1>
        <p className="m-0 mt-1" style={{ color: 'var(--fg-2)' }}>
          IoT discovery, device rankings and responsible disclosure. The browser traffic monitor now lives at <a href="https://siem.idarti.com/">siem.idarti.com</a>.
        </p>
      </header>

      <IoTSecurity />

      <section className="ld-panel mt-8" aria-labelledby="ledger-roadmap">
        <p className="ld-label" id="ledger-roadmap">
          The ledger - in design
        </p>
        <p className="mt-2">
          FirmProof is building a public registry of IoT devices and firmware lineages with an open security
          score (CVE history, patch speed, update cadence) and a responsible-disclosure bounty layer. The
          registry, scoring engine and attestation services are not live yet; this console is the first
          shipped piece. No device scores are shown until the scoring engine publishes real data.
        </p>
      </section>
    </>
  );
}
