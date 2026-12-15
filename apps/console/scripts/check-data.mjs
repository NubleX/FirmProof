// Stops the build when the published data or the generated meta files are missing.
// npm run build first copies them from services/cve-oracle/data (in git, the public ledger) with
// sync-data; if that copy failed, failing here keeps the live site instead of deploying an empty one.
import { existsSync } from 'node:fs';

const need = ['data/console.json', 'data/snapshot.json', 'data/scores.json', 'data/latest.json', 'llms.txt', 'sitemap.xml', 'robots.txt'];
const missing = need.filter((f) => !existsSync(`public/${f}`));
if (missing.length > 0) {
  console.error(`check-data: missing public/${missing.join(', public/')}. Check services/cve-oracle/data/latest.json and npm run sync-data.`);
  process.exit(1);
}
