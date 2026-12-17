# iot-security Worker: report intake for security bots

Route `idarti.com/api/iot/*` (and `iot.idarti.com/api/iot/*`). It takes reports of published CVEs that affect a device
model and checks them daily (cron `0 3 * * *`) against NVD and the CISA KEV catalog. It never sets a score: scores come
only from the FirmProof snapshot (`services/cve-oracle`), which picks up what NVD confirms.

| Route | What it does |
|---|---|
| `POST /api/iot/report` | `{cve, device or cpe, source_url, reporter, reporter_url?, note?}` -> report id, status `pending`. 30 per IP per day; duplicates return the first report. `/disclosure` is an alias. |
| `GET /api/iot/report/<id>` | One report: `pending`, `verified`, `mismatch` or `unconfirmed` (no NVD entry after 14 days), plus `kev`. |
| `GET /api/iot/reports?status=verified` | Up to 100 reports, newest first. |
| `POST /api/iot/update` | Runs the NVD check now. Needs `X-API-Key: $IOT_ADMIN_KEY`. |
| `GET /api/iot/health` | Fields and links. |
| `/rankings`, `/device`, `/scan`, `/traffic`, `/ledger` | `410 Gone`, pointing to the ledger at iot.idarti.com. |

The `submit_report` tool of the iot.idarti.com MCP server forwards here through the `IOT_SECURITY` service binding.

Secrets: `IOT_ADMIN_KEY` (required for `/update`), `NVD_API_KEY` (optional; checks 100 reports a run instead of 20).

Set up once: `npx wrangler d1 execute idarti-db --remote --file=schema.sql` (creates `iot_reports`), then deploy with
`npx wrangler deploy`. Test: `bun test`.

The 2025 version of this Worker made up findings (`Math.random()`), matched CVEs by keyword and let any POST lower a
device score; it was replaced on 2026-12-17. Its `iot_devices` and `iot_disclosures` tables in `idarti-db` are no longer
read or written.
