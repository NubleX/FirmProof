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

-- Insert sample data
INSERT OR IGNORE INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, firmware_version, grade)
VALUES
  ('Apple', 'HomePod', 95, 2, '2025-10-01', '18.0', 'A+'),
  ('Google', 'Nest Hub Max', 92, 3, '2025-09-28', '2.56.1', 'A'),
  ('Amazon', 'Echo Show 15', 88, 5, '2025-09-25', '7890123456', 'B+'),
  ('Ring', 'Video Doorbell Pro', 82, 8, '2025-09-20', '1.20.5', 'B'),
  ('TP-Link', 'Tapo C200', 75, 12, '2025-09-15', '1.3.3', 'C+'),
  ('Wyze', 'Cam v3', 68, 15, '2025-08-30', '4.36.11.6732', 'C'),
  ('Generic', 'IP Camera X100', 45, 28, '2024-12-01', 'unknown', 'F');
