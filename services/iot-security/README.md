# IoT Security Worker - Automatic Vulnerability Tracking

## Overview

This worker automatically maintains an up-to-date database of IoT device security rankings by:

1. **Scheduled Updates** - Runs daily at 3 AM UTC via cron trigger
2. **Real-time Updates** - Updates rankings when new vulnerability reports are submitted
3. **NVD Integration** - Fetches latest CVE data from National Vulnerability Database

## Features

### 1. Automatic Scheduled Updates

**Cron Schedule**: `0 3 * * *` (Daily at 3 AM UTC)

The worker automatically:
- Fetches latest IoT-related CVEs from NVD API (last 7 days)
- Filters for IoT devices using keywords and vendor matching
- Updates device vulnerability counts and security scores
- Recalculates security grades (A+ to F)

**Monitored IoT Vendors:**
- Hikvision, Dahua, Foscam, D-Link, TP-Link, Netgear
- ASUS, Linksys, Ring, Nest, Wyze, Amcrest, Reolink
- Axis, Bosch, Samsung, LG, Philips, Belkin, Sonoff

**IoT Keywords Tracked:**
- Camera, Router, Gateway, Sensor, Thermostat
- Doorbell, Smart Home, IP Camera, IoT, Firmware

### 2. Real-time Report Processing

When a new vulnerability disclosure is submitted via `/api/iot/disclosure`:

1. Stores disclosure in D1 database
2. **Automatically updates** the affected device's security score
3. Increases vulnerability count
4. Recalculates security grade
5. Updates `last_updated` timestamp

**Severity-based Score Penalties:**
- CRITICAL: -20 points
- HIGH: -12 points
- MEDIUM: -6 points
- LOW: -2 points

### 3. Manual Update Trigger

For testing or immediate updates:

```bash
curl -X POST https://idarti.com/api/iot/update
```

Response:
```json
{
  "success": true,
  "message": "Database update completed",
  "result": {
    "success": true,
    "processed": 15
  },
  "timestamp": "2025-11-27T03:00:00.000Z"
}
```

## API Endpoints

### GET /api/iot/rankings
Returns top 50 worst IoT devices sorted by security score (ascending).

### GET /api/iot/device?manufacturer=X&model=Y
Get detailed security info for a specific device.

### POST /api/iot/disclosure
Submit new vulnerability disclosure (auto-updates rankings).

### POST /api/iot/scan
Scan a device and get security assessment.

### POST /api/iot/update
Manually trigger database update from NVD.

### GET /api/iot/health
Health check and worker status.

## Database Schema

### iot_devices Table
```sql
CREATE TABLE iot_devices (
  id INTEGER PRIMARY KEY,
  manufacturer TEXT NOT NULL,
  device_model TEXT NOT NULL,
  security_score INTEGER DEFAULT 0,
  vulnerability_count INTEGER DEFAULT 0,
  last_updated TEXT NOT NULL,
  firmware_version TEXT,
  grade TEXT,
  UNIQUE(manufacturer, device_model)
);
```

### iot_disclosures Table
```sql
CREATE TABLE iot_disclosures (
  id INTEGER PRIMARY KEY,
  disclosure_id TEXT UNIQUE NOT NULL,
  manufacturer TEXT NOT NULL,
  model TEXT NOT NULL,
  vulnerability_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  description TEXT,
  poc TEXT,
  contact_email TEXT,
  status TEXT DEFAULT 'submitted',
  submitted_at TEXT NOT NULL,
  vendor_notified_at TEXT,
  disclosed_at TEXT
);
```

## NVD API Integration

**Base URL**: `https://services.nvd.nist.gov/rest/json/cves/2.0`

**Rate Limits**: 5 requests per 30 seconds (public), 50/30s (with API key)

**Data Fetched**:
- CVE ID and description
- CVSS v3.1 severity and score
- Publication date
- Vendor/product from CPE data

**Filtering Logic**:
1. Fetch CVEs from last 7 days
2. Check description for IoT keywords
3. Check for known IoT vendor names
4. Extract vendor/product from CPE data
5. Match against existing database entries
6. Update scores and vulnerability counts

## How It Works

### Daily Update Flow

```
03:00 UTC - Cron Trigger
    ↓
Fetch last 7 days of CVEs from NVD
    ↓
Filter for IoT-related CVEs
    ↓
For each matching CVE:
    ├─ Extract vendor/product
    ├─ Find matching devices in DB
    ├─ Calculate score penalty
    ├─ Update vulnerability count
    ├─ Update security score
    └─ Recalculate grade
    ↓
Store update timestamp in KV
```

### Disclosure Submission Flow

```
User submits disclosure → /api/iot/disclosure
    ↓
Validate required fields
    ↓
Generate disclosure ID (IOTD-YYYY-NNNN)
    ↓
Store in D1 + KV
    ↓
Find device in database
    ↓
If found:
    ├─ +1 vulnerability count
    ├─ Apply severity penalty
    ├─ Recalculate grade
    └─ Update last_updated
    ↓
If not found:
    ├─ Create new device entry
    ├─ Start at score 70
    ├─ Apply severity penalty
    └─ Set initial grade
    ↓
Return disclosure ID + timeline
```

## Testing

### Test Manual Update
```bash
curl -X POST https://idarti.com/api/iot/update
```

### Test Disclosure Submission
```bash
curl -X POST https://idarti.com/api/iot/disclosure \
  -H "Content-Type: application/json" \
  -d '{
    "manufacturer": "TestCorp",
    "model": "TestCam-2000",
    "vulnerability_type": "Authentication Bypass",
    "severity": "HIGH",
    "description": "Default credentials allow unauthorized access",
    "contact_email": "researcher@example.com"
  }'
```

### Verify Rankings Updated
```bash
curl https://idarti.com/api/iot/rankings | jq '.rankings[] | select(.manufacturer=="TestCorp")'
```

## Monitoring

Check last update timestamp:
```bash
# Via KV namespace
wrangler kv:key get --namespace-id=d179e3eb97964df3a3eb148838c9da34 last_update
```

View worker logs:
```bash
wrangler tail idarti-iot-security
```

Check cron trigger status:
```bash
wrangler deployments list
```

## Deployment

```bash
cd workers/iot-security
npx wrangler deploy
```

The cron trigger is automatically configured via `wrangler.toml`:
```toml
[triggers]
crons = ["0 3 * * *"]
```

## Future Enhancements

- [ ] NVD API key for higher rate limits
- [ ] Webhook notifications for new CVEs
- [ ] Email alerts for affected devices
- [ ] Vendor notification automation
- [ ] Public disclosure scheduling
- [ ] CVE trending analysis
- [ ] Device firmware version tracking
- [ ] Exploit availability detection
- [ ] EPSS score integration
