// Stops the build when the published data or the generated meta files are missing.
// They are not in git (npm run sync-data writes them), so a build from a clean clone, such as
// Cloudflare Workers Builds, would deploy a console with no data. Failing here keeps the live site.
import { existsSync } from 'node:fs';

const need = ['data/console.json', 'data/snapshot.json', 'data/scores.json', 'data/latest.json', 'llms.txt', 'sitemap.xml', 'robots.txt'];
const missing = need.filter((f) => !existsSync(`public/${f}`));
if (missing.length > 0) {
  console.error(`check-data: missing public/${missing.join(', public/')}. Run npm run sync-data, then build and deploy from that machine.`);
  process.exit(1);
}
