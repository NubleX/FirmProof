-- IoT Security Database Schema

-- IoT Devices Table
CREATE TABLE IF NOT EXISTS iot_devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  manufacturer TEXT NOT NULL,
  device_model TEXT NOT NULL,
  security_score INTEGER DEFAULT 0,
  vulnerability_count INTEGER DEFAULT 0,
  last_updated TEXT NOT NULL,
  firmware_version TEXT,
  grade TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(manufacturer, device_model)
);

-- Create index for faster lookups
CREATE INDEX IF NOT EXISTS idx_iot_devices_score ON iot_devices(security_score DESC);
CREATE INDEX IF NOT EXISTS idx_iot_devices_manufacturer ON iot_devices(manufacturer);

-- IoT Vulnerability Disclosures Table
CREATE TABLE IF NOT EXISTS iot_disclosures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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
  disclosed_at TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Create index for disclosures
CREATE INDEX IF NOT EXISTS idx_iot_disclosures_id ON iot_disclosures(disclosure_id);
CREATE INDEX IF NOT EXISTS idx_iot_disclosures_status ON iot_disclosures(status);
CREATE INDEX IF NOT EXISTS idx_iot_disclosures_device ON iot_disclosures(manufacturer, model);

-- No seed rows: every device and score comes from a computed FirmProof snapshot
-- (services/cve-oracle, packages/scoring). Invented sample rows were removed on 2026-12-04.

-- Reports from security bots and researchers (src/reports.ts). A report never changes a score: the daily run checks
-- it against NVD and CISA KEV, and the ledger snapshot (services/cve-oracle) scores what NVD confirms.
CREATE TABLE IF NOT EXISTS iot_reports (
  id TEXT PRIMARY KEY,
  cve TEXT NOT NULL,
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  source_url TEXT NOT NULL,
  reporter TEXT NOT NULL,
  reporter_url TEXT,
  note TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  kev INTEGER NOT NULL DEFAULT 0,
  reason TEXT,
  submitted_at TEXT NOT NULL,
  checked_at TEXT,
  UNIQUE(cve, vendor, product, reporter)
);
CREATE INDEX IF NOT EXISTS idx_iot_reports_status ON iot_reports(status, submitted_at);
