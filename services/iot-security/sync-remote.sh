#!/bin/bash

# Clear existing data from remote
npx wrangler d1 execute idarti-db --remote --command="DELETE FROM iot_devices"

# Insert the worst 50 devices in batches (due to command length limits)
# Batch 1: CRITICAL (F Grade)
npx wrangler d1 execute idarti-db --remote --command="
INSERT INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, firmware_version, grade) VALUES
('Hikvision', 'DS-2CD2xx2F-I', 12, 47, '2024-01-15', 'V5.4.5', 'F'),
('Dahua', 'DH-IPC-HFW1xxx', 15, 43, '2024-02-10', 'V2.622.0000', 'F'),
('Foscam', 'C1', 18, 38, '2023-11-20', 'V1.11.1.18', 'F'),
('D-Link', 'DCS-930L', 20, 35, '2023-08-15', 'V1.04', 'F'),
('TRENDnet', 'TV-IP110W', 22, 34, '2023-09-01', 'V1.2.2', 'F'),
('Xiongmai', 'NetSurveillance', 24, 41, '2024-01-05', 'V3.420.0000', 'F'),
('GoAhead', 'IP Camera', 25, 39, '2023-12-01', 'V2.5', 'F'),
('TP-Link', 'NC200', 28, 31, '2023-10-12', 'V1.0.9', 'F'),
('Reolink', 'RLC-410', 30, 28, '2024-01-20', 'V2.0.0.448', 'F'),
('Amcrest', 'IP2M-841', 32, 30, '2023-12-15', 'V2.520.AC00.18', 'F')
"

# Batch 2: More F Grade
npx wrangler d1 execute idarti-db --remote --command="
INSERT INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, firmware_version, grade) VALUES
('Wyze', 'Cam v2', 35, 26, '2024-02-01', 'V4.9.8.1002', 'F'),
('Belkin', 'WeMo Insight', 38, 24, '2023-07-20', 'WeMo_WW_2.00.11408', 'F'),
('Netgear', 'Arlo Pro', 40, 22, '2023-11-10', 'V1.3.319', 'F'),
('Linksys', 'WVC54GCA', 42, 25, '2023-09-15', 'V1.00R22', 'D'),
('Nest', 'Cam IQ', 45, 18, '2024-01-08', 'V5.2.1-1', 'D'),
('Ring', 'Video Doorbell 2', 47, 20, '2023-12-20', 'V1.4.36', 'D'),
('Eufy', 'Indoor Cam 2K', 48, 19, '2024-02-05', 'V2.0.7.9', 'D'),
('Zmodo', 'ZH-IXY1D', 50, 21, '2023-10-25', 'V1.0.04', 'D'),
('Lorex', 'LNB3163B', 52, 17, '2023-11-30', 'V2.800.0000', 'D'),
('Swann', 'SWWHD-INTCAM', 53, 16, '2024-01-12', 'V1.0.3', 'D')
"

# Batch 3: D Grade
npx wrangler d1 execute idarti-db --remote --command="
INSERT INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, firmware_version, grade) VALUES
('Blink', 'XT2', 55, 15, '2023-12-08', 'V9.21', 'D'),
('Samsung', 'SmartThings Hub v2', 56, 18, '2024-02-15', 'V0.43.7', 'D'),
('Philips', 'Hue Bridge v1', 58, 14, '2023-08-22', 'V01.03.00', 'D'),
('Arlo', 'Essential Indoor', 60, 13, '2024-01-25', 'V1.11.0_551', 'D'),
('Yi', 'Home Camera 3', 62, 14, '2023-11-15', 'V4.5.0_20200617', 'C'),
('Sonoff', 'Basic R2', 64, 12, '2023-10-10', 'V3.7.0', 'C'),
('Tapo', 'C200', 65, 11, '2024-02-10', 'V1.1.15', 'C'),
('Kasa', 'KC100', 66, 13, '2023-12-05', 'V2.0.7', 'C'),
('SimpliSafe', 'SimpliCam', 68, 10, '2024-01-18', 'V1.5.1.1155', 'C'),
('Honeywell', 'Lyric C1', 70, 12, '2023-11-28', 'V1.0.11.6', 'C')
"

# Batch 4: C/C+ Grade
npx wrangler d1 execute idarti-db --remote --command="
INSERT INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, firmware_version, grade) VALUES
('Vivint', 'Outdoor Camera Pro', 72, 9, '2024-02-08', 'V4.9.0', 'C+'),
('ADT', 'Pulse Camera', 73, 11, '2023-10-30', 'V2.1.4', 'C+'),
('Logitech', 'Circle View', 74, 8, '2024-01-22', 'V8.8.1.1', 'C+'),
('Ecobee', 'SmartCamera', 75, 9, '2023-12-12', 'V1.0.0.279', 'C+'),
('August', 'Doorbell Cam Pro', 76, 7, '2024-02-01', 'V1.5.11', 'B'),
('Canary', 'All-in-One', 78, 8, '2023-11-18', 'V2.9.0', 'B'),
('Netatmo', 'Welcome', 79, 6, '2024-01-15', 'V4.4.6', 'B'),
('Arlo', 'Pro 4', 80, 7, '2023-12-28', 'V1.12.1.2_79b85', 'B'),
('Google', 'Nest Cam (battery)', 82, 5, '2024-02-12', 'V240115.00.50', 'B+'),
('Amazon', 'Blink Outdoor', 83, 6, '2024-01-08', 'V10.44', 'B+')
"

# Batch 5: B/B+ Grade
npx wrangler d1 execute idarti-db --remote --command="
INSERT INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, firmware_version, grade) VALUES
('UniFi', 'G3 Instant', 84, 5, '2023-11-25', 'V4.69.54', 'B+'),
('Ubiquiti', 'UniFi Protect G4 Pro', 85, 4, '2024-02-15', 'V4.70.23', 'B+'),
('Axis', 'M1065-LW', 87, 4, '2024-01-30', 'V10.12.167', 'A'),
('Bosch', 'FLEXIDOME IP 3000i', 88, 3, '2023-12-18', 'V8.00.0229', 'A'),
('Hanwha', 'Wisenet QNO-7080R', 89, 3, '2024-02-05', 'V2.50_220311', 'A'),
('Sony', 'SNC-EB630', 90, 3, '2024-01-12', 'V2.8.2', 'A'),
('Panasonic', 'WV-S1531LN', 92, 2, '2023-11-08', 'V2.85', 'A'),
('Verkada', 'CD62', 93, 2, '2024-02-18', 'V11.3.2', 'A'),
('Avigilon', 'H4 HD', 94, 2, '2024-01-25', 'V7.12.0.54', 'A'),
('Genetec', 'Streamvault', 95, 1, '2024-02-10', 'V5.11.3.0', 'A+')
"

echo "Remote database populated with 50 devices"
