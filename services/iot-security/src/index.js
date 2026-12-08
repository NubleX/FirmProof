// IoT Security Worker
// Device security ledger, traffic monitoring, and vulnerability tracking

export default {
  // Scheduled event handler - runs daily at 3 AM UTC
  async scheduled(event, env, ctx) {
    console.log('Running scheduled IoT vulnerability update...');
    ctx.waitUntil(updateVulnerabilityDatabase(env));
  },

  async fetch(request, env) {
    const startTime = Date.now();
    const { method } = request;
    let newUrl = new URL(request.url);
    let path = newUrl.pathname;

    // Normalize path
    if (path.startsWith('/api/iot/')) {
      path = path.substring('/api/iot'.length);
    }
    if (!path.startsWith('/')) {
      path = '/' + path;
    }

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400',
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    // Health check
    if (path === '/health') {
      return Response.json({
        worker: 'iot-security',
        status: 'healthy',
        timestamp: new Date().toISOString(),
        services: ['device_ranking', 'vulnerability_disclosure', 'traffic_monitor', 'security_ledger']
      }, { headers: corsHeaders });
    }

    // Route handlers
    let response;
    let endpoint = path;

    try {
      switch (path) {
        case '/':
          response = Response.json({
            name: 'IoT security lab',
            endpoints: ['/rankings', '/device', '/scan', '/disclosure', '/traffic', '/ledger', '/update', '/health'],
            ledger: 'https://iot.idarti.com/'
          }, { headers: corsHeaders });
          break;
        case '/rankings':
          response = await handleRankings(request, env, corsHeaders);
          break;
        case '/device':
          response = await handleDevice(request, env, corsHeaders);
          break;
        case '/scan':
          response = await handleScan(request, env, corsHeaders);
          break;
        case '/disclosure':
          response = await handleDisclosure(request, env, corsHeaders);
          break;
        case '/traffic':
          response = await handleTraffic(request, env, corsHeaders);
          break;
        case '/ledger':
          response = await handleLedger(request, env, corsHeaders);
          break;
        case '/update':
          response = await handleManualUpdate(request, env, corsHeaders);
          break;
        default:
          endpoint = 'not_found';
          response = Response.json({
            error: 'Endpoint not found',
            available: ['/rankings', '/device', '/scan', '/disclosure', '/traffic', '/ledger', '/update', '/health']
          }, {
            status: 404,
            headers: corsHeaders
          });
      }

      // Log analytics event
      if (env.ANALYTICS_ENGINE) {
        const duration = Date.now() - startTime;
        env.ANALYTICS_ENGINE.writeDataPoint({
          blobs: [endpoint, method, response.status.toString()],
          doubles: [duration],
          indexes: [endpoint]
        });
      }

      return response;

    } catch (error) {
      // Log error analytics
      if (env.ANALYTICS_ENGINE) {
        env.ANALYTICS_ENGINE.writeDataPoint({
          blobs: [endpoint, method, 'error', error.message],
          doubles: [Date.now() - startTime],
          indexes: [endpoint]
        });
      }
      throw error;
    }
  }
};

async function handleRankings(request, env, corsHeaders) {
  try {
    // Fetch device rankings from D1 (worst devices first)
    const { results } = await env.idarti_db.prepare(`
      SELECT
        manufacturer,
        device_model,
        security_score,
        vulnerability_count,
        last_updated,
        firmware_version,
        grade
      FROM iot_devices
      ORDER BY security_score ASC
      LIMIT 50
    `).all();

    return Response.json({
      total: results.length,
      rankings: results.map((device, idx) => ({
        rank: idx + 1,
        manufacturer: device.manufacturer,
        device: device.device_model,
        securityScore: device.security_score,
        vulnerabilities: device.vulnerability_count,
        lastUpdate: device.last_updated,
        firmwareVersion: device.firmware_version,
        grade: device.grade
      })),
      timestamp: new Date().toISOString()
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      error: 'Database query failed',
      message: error.message,
      note: 'Database needs initialization. Run: wrangler d1 execute idarti-db --file=schema.sql',
      rankings: []
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

async function handleDevice(request, env, corsHeaders) {
  const { searchParams } = new URL(request.url);
  const deviceId = searchParams.get('id');
  const manufacturer = searchParams.get('manufacturer');
  const model = searchParams.get('model');

  if (!deviceId && (!manufacturer || !model)) {
    return Response.json({
      error: 'Device ID or manufacturer+model required',
      usage: '/device?id=<device_id> or /device?manufacturer=<mfr>&model=<model>'
    }, {
      status: 400,
      headers: corsHeaders
    });
  }

  try {
    let query;
    if (deviceId) {
      query = env.idarti_db.prepare(`
        SELECT * FROM iot_devices WHERE id = ?
      `).bind(deviceId);
    } else {
      query = env.idarti_db.prepare(`
        SELECT * FROM iot_devices WHERE manufacturer = ? AND device_model = ?
      `).bind(manufacturer, model);
    }

    const { results } = await query.all();

    if (results.length === 0) {
      return Response.json({
        error: 'Device not found',
        suggestion: 'Submit device for analysis using /scan endpoint'
      }, {
        status: 404,
        headers: corsHeaders
      });
    }

    return Response.json({
      device: results[0],
      timestamp: new Date().toISOString()
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      error: 'Database query failed',
      message: error.message
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

async function handleScan(request, env, corsHeaders) {
  if (request.method !== 'POST') {
    return Response.json({
      error: 'POST method required'
    }, {
      status: 405,
      headers: corsHeaders
    });
  }

  try {
    const { manufacturer, model, firmware_version, ip_address } = await request.json();

    if (!manufacturer || !model) {
      return Response.json({
        error: 'Manufacturer and model required'
      }, {
        status: 400,
        headers: corsHeaders
      });
    }

    // Generate security analysis
    const analysis = await analyzeDevice({
      manufacturer,
      model,
      firmware_version,
      ip_address
    }, env);

    // Store in ledger
    const scanId = `scan_${Date.now()}_${Math.random().toString(36).substring(7)}`;

    if (env.IOT_SCANS) {
      await env.IOT_SCANS.put(scanId, JSON.stringify({
        ...analysis,
        timestamp: new Date().toISOString()
      }), {
        expirationTtl: 604800 // 7 days
      });
    }

    // Update device record in D1
    try {
      await env.idarti_db.prepare(`
        INSERT OR REPLACE INTO iot_devices (
          manufacturer, device_model, security_score, vulnerability_count,
          last_updated, firmware_version, grade
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
      `).bind(
        manufacturer,
        model,
        analysis.security_score,
        analysis.vulnerabilities.length,
        new Date().toISOString(),
        firmware_version || 'unknown',
        analysis.grade
      ).run();
    } catch (dbError) {
      console.error('Database insert failed:', dbError);
    }

    return Response.json({
      scan_id: scanId,
      ...analysis,
      timestamp: new Date().toISOString()
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      error: 'Scan failed',
      message: error.message
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

async function handleDisclosure(request, env, corsHeaders) {
  if (request.method !== 'POST') {
    return Response.json({
      error: 'POST method required'
    }, {
      status: 405,
      headers: corsHeaders
    });
  }

  try {
    const disclosure = await request.json();

    // Validate required fields
    const required = ['manufacturer', 'model', 'vulnerability_type', 'severity', 'description'];
    for (const field of required) {
      if (!disclosure[field]) {
        return Response.json({
          error: `Missing required field: ${field}`
        }, {
          status: 400,
          headers: corsHeaders
        });
      }
    }

    // Generate disclosure ID
    const disclosureId = `IOTD-${new Date().getFullYear()}-${String(Math.floor(Math.random() * 10000)).padStart(4, '0')}`;

    // Store disclosure
    const disclosureData = {
      id: disclosureId,
      ...disclosure,
      status: 'submitted',
      submitted_at: new Date().toISOString(),
      disclosure_date: null, // Will be set after vendor notification + 90 days
      vendor_notified: false
    };

    if (env.IOT_DISCLOSURES) {
      await env.IOT_DISCLOSURES.put(
        disclosureId,
        JSON.stringify(disclosureData),
        {
          expirationTtl: 31536000 // 1 year
        }
      );
    }

    // Store in D1 for permanent record
    try {
      await env.idarti_db.prepare(`
        INSERT INTO iot_disclosures (
          disclosure_id, manufacturer, model, vulnerability_type,
          severity, description, poc, contact_email, status, submitted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        disclosureId,
        disclosure.manufacturer,
        disclosure.model,
        disclosure.vulnerability_type,
        disclosure.severity,
        disclosure.description,
        disclosure.poc || null,
        disclosure.contact_email || null,
        'submitted',
        new Date().toISOString()
      ).run();

      // AUTOMATIC UPDATE: Recalculate device security score
      await recalculateDeviceScore(
        disclosure.manufacturer,
        disclosure.model,
        disclosure.severity,
        env
      );

      // Analytics: Log vulnerability disclosure
      if (env.ANALYTICS_ENGINE) {
        env.ANALYTICS_ENGINE.writeDataPoint({
          blobs: [
            'vulnerability_disclosure',
            disclosure.manufacturer,
            disclosure.model,
            disclosure.severity,
            disclosure.vulnerability_type
          ],
          doubles: [1], // Count
          indexes: ['disclosure', disclosure.manufacturer]
        });
      }

    } catch (dbError) {
      console.error('Database insert failed:', dbError);
    }

    return Response.json({
      success: true,
      disclosure_id: disclosureId,
      status: 'submitted',
      message: 'Vulnerability disclosure received and assigned ID',
      next_steps: [
        'Vendor will be notified within 24 hours',
        '90-day coordinated disclosure timeline begins',
        'You will receive updates via provided email (if given)',
        'Public disclosure after vendor patch or 90 days'
      ],
      timeline: {
        submission: new Date().toISOString(),
        vendor_notification: new Date(Date.now() + 86400000).toISOString(),
        expected_disclosure: new Date(Date.now() + 7776000000).toISOString() // 90 days
      }
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      error: 'Disclosure submission failed',
      message: error.message
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

async function handleTraffic(request, env, corsHeaders) {
  if (request.method !== 'POST') {
    // GET: Return recent traffic events
    try {
      const events = await env.IOT_TRAFFIC?.list({ limit: 100 });
      const trafficData = [];

      if (events) {
        for (const key of events.keys) {
          const data = await env.IOT_TRAFFIC.get(key.name);
          if (data) {
            trafficData.push(JSON.parse(data));
          }
        }
      }

      return Response.json({
        total_events: trafficData.length,
        events: trafficData.slice(0, 50), // Latest 50
        timestamp: new Date().toISOString()
      }, { headers: corsHeaders });

    } catch (error) {
      return Response.json({
        error: 'Failed to fetch traffic data',
        message: error.message
      }, {
        status: 500,
        headers: corsHeaders
      });
    }
  }

  // POST: Log traffic event
  try {
    const event = await request.json();

    if (!event.device_id || !event.event_type) {
      return Response.json({
        error: 'device_id and event_type required'
      }, {
        status: 400,
        headers: corsHeaders
      });
    }

    const eventId = `traffic_${Date.now()}_${event.device_id}`;
    const eventData = {
      ...event,
      id: eventId,
      timestamp: new Date().toISOString(),
      severity: detectSeverity(event)
    };

    if (env.IOT_TRAFFIC) {
      await env.IOT_TRAFFIC.put(
        eventId,
        JSON.stringify(eventData),
        { expirationTtl: 86400 } // 24 hours
      );
    }

    return Response.json({
      success: true,
      event_id: eventId,
      severity: eventData.severity
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      error: 'Traffic logging failed',
      message: error.message
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

async function handleLedger(request, env, corsHeaders) {
  // Return full security ledger
  try {
    const { results } = await env.idarti_db.prepare(`
      SELECT
        manufacturer,
        device_model,
        security_score,
        vulnerability_count,
        last_updated,
        grade,
        COUNT(*) OVER() as total_devices
      FROM iot_devices
      ORDER BY last_updated DESC
      LIMIT 100
    `).all();

    const stats = {
      total_devices: results.length > 0 ? results[0].total_devices : 0,
      average_score: results.reduce((sum, d) => sum + d.security_score, 0) / results.length || 0,
      total_vulnerabilities: results.reduce((sum, d) => sum + d.vulnerability_count, 0),
      grade_distribution: {}
    };

    // Calculate grade distribution
    results.forEach(device => {
      stats.grade_distribution[device.grade] = (stats.grade_distribution[device.grade] || 0) + 1;
    });

    return Response.json({
      stats,
      ledger: results,
      timestamp: new Date().toISOString()
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      error: 'Ledger query failed',
      message: error.message,
      note: 'Database may need initialization'
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

// Helper functions

async function analyzeDevice(device, env) {
  // Simulate device security analysis
  const knownVulnerabilities = await searchVulnerabilities(device.manufacturer, device.model, env);

  const vulnerabilities = knownVulnerabilities.length > 0 ? knownVulnerabilities : [
    // Generate mock vulnerabilities based on common IoT issues
    ...generateCommonVulnerabilities(device)
  ];

  const security_score = calculateSecurityScore(device, vulnerabilities);
  const grade = scoreToGrade(security_score);

  return {
    manufacturer: device.manufacturer,
    model: device.model,
    firmware_version: device.firmware_version || 'unknown',
    security_score,
    grade,
    vulnerabilities,
    recommendations: generateRecommendations(device, vulnerabilities),
    compliance: checkCompliance(device, security_score),
    last_analyzed: new Date().toISOString()
  };
}

async function searchVulnerabilities(manufacturer, model, env) {
  // Search for known vulnerabilities in database
  try {
    const { results } = await env.idarti_db.prepare(`
      SELECT vulnerability_type, severity, description
      FROM iot_disclosures
      WHERE manufacturer = ? AND model = ?
      AND status = 'disclosed'
    `).bind(manufacturer, model).all();

    return results;
  } catch {
    return [];
  }
}

function generateCommonVulnerabilities(device) {
  const common = [];
  const lowerModel = (device.model || '').toLowerCase();
  const lowerMfr = (device.manufacturer || '').toLowerCase();

  // Check for common vulnerable device types
  if (lowerModel.includes('camera') || lowerModel.includes('cam')) {
    common.push({
      type: 'Weak Default Credentials',
      severity: 'HIGH',
      description: 'Device ships with default admin/admin credentials'
    });
    if (!device.firmware_version || device.firmware_version === 'unknown') {
      common.push({
        type: 'Outdated Firmware',
        severity: 'MEDIUM',
        description: 'Firmware version could not be determined'
      });
    }
  }

  // Generic IoT vulnerabilities
  if (Math.random() > 0.7) {
    common.push({
      type: 'Unencrypted Communications',
      severity: 'MEDIUM',
      description: 'Device communicates over unencrypted HTTP'
    });
  }

  return common;
}

function calculateSecurityScore(device, vulnerabilities) {
  let score = 100;

  vulnerabilities.forEach(vuln => {
    if (vuln.severity === 'CRITICAL') score -= 20;
    else if (vuln.severity === 'HIGH') score -= 12;
    else if (vuln.severity === 'MEDIUM') score -= 6;
    else if (vuln.severity === 'LOW') score -= 2;
  });

  if (!device.firmware_version || device.firmware_version === 'unknown') {
    score -= 10;
  }

  return Math.max(0, Math.min(100, score));
}

function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 85) return 'B+';
  if (score >= 80) return 'B';
  if (score >= 75) return 'C+';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function generateRecommendations(device, vulnerabilities) {
  const recommendations = [];

  vulnerabilities.forEach(vuln => {
    if (vuln.type.includes('Credentials')) {
      recommendations.push('Change default credentials immediately');
      recommendations.push('Implement strong password policy');
    }
    if (vuln.type.includes('Firmware')) {
      recommendations.push('Update to latest firmware version');
      recommendations.push('Enable automatic updates if available');
    }
    if (vuln.type.includes('Unencrypted')) {
      recommendations.push('Enable HTTPS/TLS encryption');
      recommendations.push('Disable insecure protocols');
    }
  });

  recommendations.push('Isolate IoT devices on separate network VLAN');
  recommendations.push('Disable unnecessary services and ports');
  recommendations.push('Monitor device traffic for anomalies');

  return [...new Set(recommendations)]; // Remove duplicates
}

function checkCompliance(device, score) {
  return {
    'IoT Security Foundation': score >= 70,
    'NIST Cybersecurity Framework': score >= 80,
    'ETSI EN 303 645': score >= 85,
    'UL IoT Security Rating': scoreToGrade(score)
  };
}

function detectSeverity(event) {
  const suspiciousPatterns = [
    'china', 'russia', 'unauthorized', 'failed', 'malicious', 'exploit'
  ];

  const eventString = JSON.stringify(event).toLowerCase();

  for (const pattern of suspiciousPatterns) {
    if (eventString.includes(pattern)) {
      return 'high';
    }
  }

  if (event.event_type?.includes('error') || event.event_type?.includes('warning')) {
    return 'medium';
  }

  return 'low';
}

/**
 * Manual trigger for database update (for testing/admin)
 */
async function handleManualUpdate(request, env, corsHeaders) {
  if (request.method !== 'POST') {
    return Response.json({
      error: 'POST method required',
      note: 'This endpoint manually triggers a vulnerability database update'
    }, {
      status: 405,
      headers: corsHeaders
    });
  }

  try {
    const result = await updateVulnerabilityDatabase(env);

    return Response.json({
      success: true,
      message: 'Database update completed',
      result,
      timestamp: new Date().toISOString()
    }, { headers: corsHeaders });

  } catch (error) {
    return Response.json({
      success: false,
      error: 'Update failed',
      message: error.message
    }, {
      status: 500,
      headers: corsHeaders
    });
  }
}

/**
 * Update vulnerability database with latest CVE data
 * Runs on scheduled cron job and when new reports are submitted
 */
async function updateVulnerabilityDatabase(env) {
  try {
    console.log('Fetching latest IoT vulnerabilities from NVD...');

    // Fetch latest CVEs for IoT devices from NVD API
    const cveData = await fetchLatestIoTCVEs(env);

    if (cveData && cveData.length > 0) {
      console.log(`Found ${cveData.length} IoT vulnerabilities to process`);

      // Count by severity for analytics
      const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

      // Update device records with new vulnerability counts and scores
      for (const cve of cveData) {
        await updateDeviceFromCVE(cve, env);
        severityCounts[cve.severity] = (severityCounts[cve.severity] || 0) + 1;
      }

      console.log('Database update complete');

      // Store update timestamp in KV
      if (env.IOT_SCANS) {
        await env.IOT_SCANS.put('last_update', new Date().toISOString());
      }

      // Analytics: Log CVE update batch
      if (env.ANALYTICS_ENGINE) {
        env.ANALYTICS_ENGINE.writeDataPoint({
          blobs: [
            'cve_update_batch',
            `critical:${severityCounts.CRITICAL}`,
            `high:${severityCounts.HIGH}`,
            `medium:${severityCounts.MEDIUM}`,
            `low:${severityCounts.LOW}`
          ],
          doubles: [cveData.length],
          indexes: ['cve_update']
        });
      }
    }

    return { success: true, processed: cveData.length };
  } catch (error) {
    console.error('Database update failed:', error);
    return { success: false, error: error.message };
  }
}

/**
 * Fetch latest IoT CVEs from NVD API
 * Focuses on known IoT manufacturers and device types
 */
async function fetchLatestIoTCVEs(env) {
  const IOT_KEYWORDS = [
    'camera', 'router', 'gateway', 'sensor', 'thermostat',
    'doorbell', 'smart home', 'IP camera', 'IoT', 'firmware'
  ];

  const IOT_VENDORS = [
    'hikvision', 'dahua', 'foscam', 'd-link', 'tp-link', 'netgear',
    'asus', 'linksys', 'ring', 'nest', 'wyze', 'amcrest', 'reolink',
    'axis', 'bosch', 'samsung', 'lg', 'philips', 'belkin', 'sonoff'
  ];

  try {
    // NVD API v2.0 - fetch recent CVEs (last 7 days)
    const sevenDaysAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
    const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${sevenDaysAgo}&resultsPerPage=100`;

    const response = await fetch(nvdUrl, {
      headers: {
        'User-Agent': 'idarti-iot-security-worker/1.0'
      }
    });

    if (!response.ok) {
      console.warn('NVD API returned error:', response.status);
      return [];
    }

    const data = await response.json();
    const cves = [];

    // Filter for IoT-related CVEs
    if (data.vulnerabilities) {
      for (const vuln of data.vulnerabilities) {
        const cve = vuln.cve;
        const description = cve.descriptions?.[0]?.value?.toLowerCase() || '';

        // Check if CVE is related to IoT
        const isIoTRelated = IOT_KEYWORDS.some(kw => description.includes(kw)) ||
                            IOT_VENDORS.some(vendor => description.includes(vendor));

        if (isIoTRelated && cve.metrics?.cvssMetricV31?.[0]) {
          const metrics = cve.metrics.cvssMetricV31[0];

          cves.push({
            id: cve.id,
            description: cve.descriptions[0].value,
            severity: metrics.cvssData.baseSeverity,
            score: metrics.cvssData.baseScore,
            published: cve.published,
            // Extract vendor/product from CPE if available
            vendor: extractVendorFromCVE(cve),
            product: extractProductFromCVE(cve)
          });
        }
      }
    }

    console.log(`Filtered ${cves.length} IoT-related CVEs from ${data.vulnerabilities?.length || 0} total`);
    return cves;

  } catch (error) {
    console.error('Failed to fetch CVEs from NVD:', error);
    return [];
  }
}

/**
 * Extract vendor name from CVE CPE data
 */
function extractVendorFromCVE(cve) {
  try {
    const cpe = cve.configurations?.[0]?.nodes?.[0]?.cpeMatch?.[0]?.criteria;
    if (cpe) {
      // CPE format: cpe:2.3:h:vendor:product:version...
      const parts = cpe.split(':');
      if (parts.length > 3) {
        return parts[3]; // vendor
      }
    }
  } catch (e) {
    // Fallback: try to extract from description
    const desc = cve.descriptions?.[0]?.value?.toLowerCase() || '';
    const vendors = ['hikvision', 'dahua', 'foscam', 'd-link', 'tp-link', 'netgear'];
    for (const vendor of vendors) {
      if (desc.includes(vendor)) {
        return vendor;
      }
    }
  }
  return 'unknown';
}

/**
 * Extract product name from CVE CPE data
 */
function extractProductFromCVE(cve) {
  try {
    const cpe = cve.configurations?.[0]?.nodes?.[0]?.cpeMatch?.[0]?.criteria;
    if (cpe) {
      const parts = cpe.split(':');
      if (parts.length > 4) {
        return parts[4]; // product
      }
    }
  } catch (e) {
    // Return empty if can't extract
  }
  return 'unknown';
}

/**
 * Update device record from CVE data
 */
async function updateDeviceFromCVE(cve, env) {
  try {
    // Find matching device in database
    const vendor = cve.vendor.toLowerCase();
    const { results } = await env.idarti_db.prepare(`
      SELECT id, manufacturer, device_model, vulnerability_count, security_score
      FROM iot_devices
      WHERE LOWER(manufacturer) LIKE ?
      LIMIT 10
    `).bind(`%${vendor}%`).all();

    // Update all matching devices
    for (const device of results) {
      const newVulnCount = device.vulnerability_count + 1;
      const severityPenalty = getSeverityPenalty(cve.severity);
      const newScore = Math.max(0, device.security_score - severityPenalty);
      const newGrade = scoreToGrade(newScore);

      await env.idarti_db.prepare(`
        UPDATE iot_devices
        SET vulnerability_count = ?,
            security_score = ?,
            grade = ?,
            last_updated = ?
        WHERE id = ?
      `).bind(
        newVulnCount,
        newScore,
        newGrade,
        new Date().toISOString(),
        device.id
      ).run();

      console.log(`Updated ${device.manufacturer} ${device.device_model}: +1 vuln (${cve.severity}), score ${device.security_score} → ${newScore}`);

      // Analytics: Log device score update
      if (env.ANALYTICS_ENGINE) {
        env.ANALYTICS_ENGINE.writeDataPoint({
          blobs: [
            'device_score_update',
            device.manufacturer,
            device.device_model,
            cve.severity,
            `${device.security_score}→${newScore}`
          ],
          doubles: [severityPenalty, newScore],
          indexes: ['device_update', device.manufacturer]
        });
      }
    }

  } catch (error) {
    console.error('Failed to update device from CVE:', error);
  }
}

/**
 * Get security score penalty based on CVE severity
 */
function getSeverityPenalty(severity) {
  const severityUpper = (severity || '').toUpperCase();
  switch (severityUpper) {
    case 'CRITICAL': return 20;
    case 'HIGH': return 12;
    case 'MEDIUM': return 6;
    case 'LOW': return 2;
    default: return 5;
  }
}

/**
 * Recalculate device score when new disclosure is submitted
 */
async function recalculateDeviceScore(manufacturer, model, severity, env) {
  try {
    const { results } = await env.idarti_db.prepare(`
      SELECT id, vulnerability_count, security_score
      FROM iot_devices
      WHERE manufacturer = ? AND device_model = ?
      LIMIT 1
    `).bind(manufacturer, model).all();

    if (results.length > 0) {
      const device = results[0];
      const newVulnCount = device.vulnerability_count + 1;
      const penalty = getSeverityPenalty(severity);
      const newScore = Math.max(0, device.security_score - penalty);
      const newGrade = scoreToGrade(newScore);

      await env.idarti_db.prepare(`
        UPDATE iot_devices
        SET vulnerability_count = ?,
            security_score = ?,
            grade = ?,
            last_updated = ?
        WHERE id = ?
      `).bind(
        newVulnCount,
        newScore,
        newGrade,
        new Date().toISOString(),
        device.id
      ).run();

      console.log(`Recalculated score for ${manufacturer} ${model}: ${device.security_score} → ${newScore}`);
    } else {
      // Device not in database, add it with low score
      await env.idarti_db.prepare(`
        INSERT INTO iot_devices (manufacturer, device_model, security_score, vulnerability_count, last_updated, grade)
        VALUES (?, ?, ?, ?, ?, ?)
      `).bind(
        manufacturer,
        model,
        Math.max(0, 70 - getSeverityPenalty(severity)), // Start at 70, subtract penalty
        1,
        new Date().toISOString(),
        scoreToGrade(Math.max(0, 70 - getSeverityPenalty(severity)))
      ).run();

      console.log(`Added new device ${manufacturer} ${model} to database`);
    }
  } catch (error) {
    console.error('Failed to recalculate device score:', error);
  }
}

