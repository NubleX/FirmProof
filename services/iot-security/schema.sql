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
