# FirmProof console (iot.idarti.com)

The first shipped piece of FirmProof: the IoT security tools that lived at idarti.com/iot until 2026-12-03 (moved from idarti-com commit `b99dd84`).

- Local network discovery (`src/utils/localNetworkScanner.ts`), run from the visitor's browser.
- The cross-tab SIEM traffic monitor moved to its own site, siem.idarti.com (repo `NubleX/siem-idarti`).
- Device rankings and vulnerability disclosure call the idarti.com Workers (`/api/iot/*`, `/api/vulnerability/*`, both CORS `*`).
- Kyber Kraaft somber register: `src/styles/app.css` maps Tailwind's blue/purple/cyan/pink scales to burnished gold and gray to warm neutrals.

The registry, scoring engine and attestation services described in `ARCHITECTURE.md` are not built yet; the page says so and shows no invented scores.

```bash
npm install
npm run dev     # http://localhost:5176
npm run build
```

Cut-over (Igor): Cloudflare Pages project from this repo with root `apps/console`, build `npm run build`, output `dist`, custom domain `iot.idarti.com`. Then idarti-com deletes its IoT code and answers 301 from `/iot`.
