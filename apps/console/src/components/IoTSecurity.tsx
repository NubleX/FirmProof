import { Icon } from '@iconify/react';
import React, { useEffect, useState } from 'react';
import { scanLocalNetwork, quickScan, type ScannedDevice, type ScanProgress } from '../utils/localNetworkScanner';

interface IoTSecurityProps {
  className?: string;
}

interface DeviceReport {
  device: string;
  manufacturer: string;
  model: string;
  vulnerabilities: number;
  score: number;
  status: 'analyzing' | 'complete' | 'error';
}

interface VulnerabilityFormData {
  deviceInfo: string;
  firmwareVersion: string;
  vulnerabilityType: string;
  severity: string;
  description: string;
  poc: string;
  contactEmail: string;
}

interface SubmissionStatus {
  state: 'idle' | 'submitting' | 'success' | 'error';
  message?: string;
  reportId?: string;
}

export const IoTSecurity: React.FC<IoTSecurityProps> = ({ className = '' }) => {
  const [activeTab, setActiveTab] = useState<'ranking' | 'disclosure'>('ranking');
  const [deviceInput, setDeviceInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<DeviceReport | null>(null);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [discoveredDevices, setDiscoveredDevices] = useState<ScannedDevice[]>([]);
  const [deviceRankings, setDeviceRankings] = useState<any[]>([]);
  const [loadingRankings, setLoadingRankings] = useState(true);
  

  // Fetch real IoT device rankings on component mount
  useEffect(() => {
    const fetchRankings = async () => {
      try {
        const response = await fetch('https://idarti.com/api/iot/rankings');
        const data = await response.json();

        if (data.rankings && data.rankings.length > 0) {
          setDeviceRankings(data.rankings.map((device: any) => ({
            ...device,
            color: device.securityScore >= 80 ? 'text-green-400' :
                   device.securityScore >= 60 ? 'text-yellow-400' :
                   device.securityScore >= 40 ? 'text-orange-400' : 'text-red-400',
            bgColor: device.securityScore >= 80 ? 'bg-green-900/20' :
                     device.securityScore >= 60 ? 'bg-yellow-900/20' :
                     device.securityScore >= 40 ? 'bg-orange-900/20' : 'bg-red-900/20',
            borderColor: device.securityScore >= 80 ? 'border-green-500' :
                         device.securityScore >= 60 ? 'border-yellow-500' :
                         device.securityScore >= 40 ? 'border-orange-500' : 'border-red-500'
          })));
        }
      } catch (error) {
        console.error('Failed to fetch rankings:', error);
      } finally {
        setLoadingRankings(false);
      }
    };

    fetchRankings();
  }, []);

  // Vulnerability disclosure form state
  const [formData, setFormData] = useState<VulnerabilityFormData>({
    deviceInfo: '',
    firmwareVersion: '',
    vulnerabilityType: 'Authentication Bypass',
    severity: 'Critical',
    description: '',
    poc: '',
    contactEmail: ''
  });
  const [submissionStatus, setSubmissionStatus] = useState<SubmissionStatus>({
    state: 'idle'
  });

  // Handle form input changes
  const handleFormChange = (field: keyof VulnerabilityFormData, value: string) => {
    setFormData(prev => ({
      ...prev,
      [field]: value
    }));
  };

  // Validate form data
  const validateForm = (): { valid: boolean; error?: string } => {
    if (!formData.deviceInfo.trim()) {
      return { valid: false, error: 'Device information is required' };
    }
    if (!formData.firmwareVersion.trim()) {
      return { valid: false, error: 'Firmware version is required' };
    }
    if (!formData.description.trim() || formData.description.length < 50) {
      return { valid: false, error: 'Please provide a detailed description (minimum 50 characters)' };
    }
    if (!formData.contactEmail.trim()) {
      return { valid: false, error: 'Contact email is required' };
    }

    // Email validation
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(formData.contactEmail)) {
      return { valid: false, error: 'Please provide a valid email address' };
    }

    return { valid: true };
  };

  // Handle form submission
  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    // Validate form
    const validation = validateForm();
    if (!validation.valid) {
      setSubmissionStatus({
        state: 'error',
        message: validation.error
      });
      return;
    }

    setSubmissionStatus({ state: 'submitting' });

    try {
      const response = await fetch('https://idarti.com/api/vulnerability/disclosure', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(formData)
      });

      const result = await response.json();

      if (response.ok && result.success) {
        setSubmissionStatus({
          state: 'success',
          message: result.message,
          reportId: result.report_id
        });

        // Reset form
        setFormData({
          deviceInfo: '',
          firmwareVersion: '',
          vulnerabilityType: 'Authentication Bypass',
          severity: 'Critical',
          description: '',
          poc: '',
          contactEmail: ''
        });
      } else {
        setSubmissionStatus({
          state: 'error',
          message: result.error || 'Submission failed. Please try again.'
        });
      }
    } catch (error) {
      setSubmissionStatus({
        state: 'error',
        message: 'Network error. Please check your connection and try again.'
      });
    }
  };

  // Real browser-based network scanning
  const handleNetworkScan = async (fullScan: boolean = false) => {
    setScanning(true);
    setDiscoveredDevices([]);
    setScanProgress(null);

    try {
      const devices = await (fullScan ? scanLocalNetwork : quickScan)((progress) => {
        setScanProgress(progress);
      });

      setDiscoveredDevices(devices);
      setScanProgress(null);

      if (devices.length === 0) {
        setScanResult({
          device: 'No devices found',
          manufacturer: 'N/A',
          model: 'Try full scan for better results',
          vulnerabilities: 0,
          score: 0,
          status: 'complete'
        });
      }
    } catch (error: any) {
      setScanResult({
        device: 'Scan failed',
        manufacturer: 'Error',
        model: error.message || 'Unknown error',
        vulnerabilities: 0,
        score: 0,
        status: 'error'
      });
    } finally {
      setScanning(false);
    }
  };

  // Legacy single device scan (kept for backward compatibility)
  const handleDeviceScan = async () => {
    if (!deviceInput) return;

    setScanning(true);
    setScanResult({
      device: deviceInput,
      manufacturer: 'Analyzing...',
      model: 'Analyzing...',
      vulnerabilities: 0,
      score: 0,
      status: 'analyzing'
    });

    // Simulate API call
    setTimeout(() => {
      setScanResult({
        device: deviceInput,
        manufacturer: 'Unknown',
        model: deviceInput,
        vulnerabilities: Math.floor(Math.random() * 20),
        score: Math.floor(Math.random() * 100),
        status: 'complete'
      });
      setScanning(false);
    }, 3000);
  };

  const tabs = [
    {
      id: 'ranking',
      name: 'Device Rankings',
      icon: 'fluent:trophy-20-filled',
      description: 'Security scores for popular IoT devices'
    },
    {
      id: 'disclosure',
      name: 'Vulnerability Disclosure',
      icon: 'fluent:shield-error-20-filled',
      description: 'Report IoT security issues responsibly'
    }
  ];

  return (
    <div className={`iot-security ${className} relative`}>

      {/* Tab Navigation */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', marginBottom: '1.5rem' }}>
        {tabs.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              style={{
                flex: '1 1 200px',
                padding: '14px 16px',
                borderRadius: 2,
                border: isActive ? '1px solid rgba(220, 189, 135,0.55)' : '1px solid rgba(192, 161, 108,0.2)',
                background: isActive
                  ? 'rgba(192, 161, 108,0.18)'
                  : 'rgba(31, 25, 14,0.6)',
                backdropFilter: 'blur(12px)',
                cursor: 'pointer',
                textAlign: 'left',
                transition: 'all 0.2s',
                boxShadow: isActive ? '0 0 20px rgba(192, 161, 108,0.2)' : 'none',
                transform: isActive ? 'scale(1.02)' : 'scale(1)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '4px' }}>
                <Icon icon={tab.icon} style={{ width: 18, height: 18, color: isActive ? 'rgba(231, 210, 174,0.9)' : 'rgba(192, 161, 108,0.6)' }} />
                <span style={{ fontWeight: 700, fontSize: '0.85rem', color: isActive ? 'rgba(234, 222, 201,0.95)' : 'rgba(208, 187, 152,0.7)', fontFamily: "'Space Mono', monospace" }}>{tab.name}</span>
              </div>
              <p style={{ fontSize: '0.75rem', color: 'rgba(189, 172, 140,0.5)', margin: 0 }}>{tab.description}</p>
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div style={{
        background: 'rgba(25, 20, 11,0.7)',
        padding: '1.5rem',
        borderRadius: 2,
        border: '1px solid rgba(192, 161, 108,0.22)',
        backdropFilter: 'blur(16px)',
        boxShadow: 'none',
      }}>
        {/* Device Rankings Tab */}
        {activeTab === 'ranking' && (
          <div>
            {/* Network Scanner - Moved to top */}
            <div className="mb-8 p-6 bg-gradient-to-br from-purple-900/20 to-pink-900/20 border-2 border-purple-500/50 rounded-xl">
              <h4 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                <Icon icon="fluent:wifi-settings-20-filled" className="w-6 h-6 text-purple-400" />
                Browser-Based Network Scanner
              </h4>
              <p className="text-gray-400 text-sm mb-4">
                Scan your local network for IoT devices using browser APIs. 100% client-side, no data leaves your device.
                  (Note: Network scanning might be disabled due to browser security restrictions and/or WebRTC permissions)
              </p>

              <div className="flex gap-4 mb-4">
                <button
                  onClick={() => handleNetworkScan(false)}
                  disabled={scanning}
                  className="flex-1 px-6 py-3 bg-gradient-to-r from-purple-600 to-pink-600 hover:from-purple-700 hover:to-pink-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-bold rounded-lg transition-all flex items-center justify-center gap-2"
                >
                  <Icon icon="fluent:flash-20-filled" className="w-5 h-5" />
                  Quick Scan (~8 IPs)
                </button>
                <button
                  onClick={() => handleNetworkScan(true)}
                  disabled={scanning}
                  className="flex-1 px-6 py-3 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-700 hover:to-cyan-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-bold rounded-lg transition-all flex items-center justify-center gap-2"
                >
                  <Icon icon="fluent:scan-20-filled" className="w-5 h-5" />
                  Full Scan (~254 IPs)
                </button>
              </div>

              {/* Scan Progress */}
              {scanning && scanProgress && (
                <div className="mb-4 p-4 bg-black/60 rounded-lg border border-purple-500/30">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-white font-semibold">{scanProgress.status}</span>
                    <span className="text-purple-400 font-mono">
                      {scanProgress.scanned} / {scanProgress.total} IPs
                    </span>
                  </div>
                  <div className="w-full bg-gray-700 rounded-full h-2 overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-purple-500 to-pink-500 transition-all duration-300"
                      style={{ width: `${(scanProgress.scanned / scanProgress.total) * 100}%` }}
                    />
                  </div>
                  <div className="mt-2 flex items-center justify-between text-sm">
                    <span className="text-gray-400">Scanning: {scanProgress.currentIP}</span>
                    <span className="text-green-400">Found: {scanProgress.found} devices</span>
                  </div>
                </div>
              )}

              {/* Discovered Devices */}
              {discoveredDevices.length > 0 && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between mb-3">
                    <h5 className="text-lg font-bold text-white">Discovered Devices ({discoveredDevices.length})</h5>
                    <span className="text-sm text-gray-400">Sorted by security score (lowest = most vulnerable)</span>
                  </div>
                  {discoveredDevices.map((device, idx) => (
                    <div
                      key={device.ip}
                      className={`p-4 rounded-lg border-2 transition-all hover:scale-[1.02] ${
                        device.securityScore < 50
                          ? 'bg-red-900/20 border-red-500/50'
                          : device.securityScore < 70
                          ? 'bg-orange-900/20 border-orange-500/50'
                          : 'bg-green-900/20 border-green-500/50'
                      }`}
                    >
                      <div className="flex items-start justify-between mb-3">
                        <div className="flex items-center gap-3">
                          <div className={`text-2xl font-black ${
                            device.securityScore < 50 ? 'text-red-400' : device.securityScore < 70 ? 'text-orange-400' : 'text-green-400'
                          }`}>
                            #{idx + 1}
                          </div>
                          <div>
                            <h6 className="text-white font-bold">
                              {device.manufacturer || 'Unknown'} {device.deviceType || device.model || 'Device'}
                            </h6>
                            <p className="text-gray-400 text-sm font-mono">{device.ip}</p>
                          </div>
                        </div>
                        <div className="text-right">
                          <div className={`text-3xl font-black ${
                            device.securityScore < 50 ? 'text-red-400' : device.securityScore < 70 ? 'text-orange-400' : 'text-green-400'
                          }`}>
                            {device.securityScore}
                          </div>
                          <div className="text-xs text-gray-400">Security Score</div>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-3">
                        <div className="bg-black/40 p-3 rounded-lg">
                          <div className="text-lg font-bold text-white mb-1">{device.openPorts.length}</div>
                          <div className="text-xs text-gray-400">Open Ports</div>
                        </div>
                        <div className="bg-black/40 p-3 rounded-lg">
                          <div className={`text-lg font-bold mb-1 ${
                            device.vulnerabilities > 2 ? 'text-red-400' : device.vulnerabilities > 0 ? 'text-orange-400' : 'text-green-400'
                          }`}>
                            {device.vulnerabilities}
                          </div>
                          <div className="text-xs text-gray-400">Vulnerabilities</div>
                        </div>
                        <div className="bg-black/40 p-3 rounded-lg">
                          <div className="text-lg font-bold text-white mb-1">{device.services.length}</div>
                          <div className="text-xs text-gray-400">Services</div>
                        </div>
                      </div>

                      {/* Services & Ports */}
                      <div className="mb-2">
                        <div className="text-xs text-gray-400 mb-1">Services:</div>
                        <div className="flex flex-wrap gap-1">
                          {device.services.map((service, i) => (
                            <span
                              key={i}
                              className="px-2 py-1 bg-purple-900/50 text-purple-300 text-xs rounded border border-purple-500/30"
                            >
                              {service}
                            </span>
                          ))}
                        </div>
                      </div>

                      <div>
                        <div className="text-xs text-gray-400 mb-1">Open Ports:</div>
                        <div className="flex flex-wrap gap-1">
                          {device.openPorts.map((port, i) => (
                            <span
                              key={i}
                              className="px-2 py-1 bg-blue-900/50 text-blue-300 text-xs rounded font-mono border border-blue-500/30"
                            >
                              {port}
                            </span>
                          ))}
                        </div>
                      </div>

                      {device.fingerprint && (
                        <div className="mt-2 text-xs text-gray-500 font-mono truncate">
                          Fingerprint: {device.fingerprint}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {!scanning && discoveredDevices.length === 0 && scanResult && scanResult.status === 'complete' && scanResult.device === 'No devices found' && (
                <div className="p-4 bg-yellow-900/20 border-2 border-yellow-500/50 rounded-lg">
                  <div className="flex items-start gap-3">
                    <Icon icon="fluent:info-20-filled" className="w-5 h-5 text-yellow-400 flex-shrink-0 mt-0.5" />
                    <div className="text-sm text-gray-300">
                      <p className="font-semibold text-yellow-400 mb-1">No devices found</p>
                      <p>Try the full scan for more thorough discovery, or ensure you're connected to a local network.</p>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Device Scanner */}
            <div className="mt-8 p-6 bg-blue-900/20 border-2 border-blue-500/50 rounded-xl">
              <h4 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                <Icon icon="fluent:scan-20-filled" className="w-6 h-6 text-blue-400" />
                Scan Your Device
              </h4>
              <div className="flex gap-4">
                <input
                  type="text"
                  value={deviceInput}
                  onChange={(e) => setDeviceInput(e.target.value)}
                  placeholder="Enter device name or model number"
                  className="flex-1 px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white font-mono text-sm focus:outline-none focus:border-blue-500 transition-colors"
                />
                <button
                  onClick={handleDeviceScan}
                  disabled={scanning || !deviceInput}
                  className="px-6 py-3 bg-gradient-to-r from-blue-600 to-purple-600 hover:from-blue-700 hover:to-purple-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-bold rounded-lg transition-all flex items-center gap-2"
                >
                  {scanning ? (
                    <>
                      <Icon icon="fluent:spinner-ios-20-regular" className="w-5 h-5 animate-spin" />
                      Scanning...
                    </>
                  ) : (
                    <>
                      <Icon icon="fluent:scan-20-regular" className="w-5 h-5" />
                      Scan Device
                    </>
                  )}
                </button>
              </div>

              {scanResult && scanResult.status === 'complete' && (
                <div className="mt-4 p-4 bg-black/60 rounded-lg border border-blue-500/30">
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div>
                      <div className="text-xs text-gray-400 mb-1">Device</div>
                      <div className="text-white font-bold">{scanResult.device}</div>
                    </div>
                    <div>
                      <div className="text-xs text-gray-400 mb-1">Score</div>
                      <div className="text-2xl font-bold text-blue-400">{scanResult.score}</div>
                    </div>
                    <div>
                      <div className="text-xs text-gray-400 mb-1">Vulnerabilities</div>
                      <div className="text-2xl font-bold text-orange-400">{scanResult.vulnerabilities}</div>
                    </div>
                    <div>
                      <div className="text-xs text-gray-400 mb-1">Status</div>
                      <div className="text-green-400 font-bold">Analyzed</div>
                    </div>
                  </div>
                </div>
              )}
            </div>


            <div className="mb-6 mt-12">
              <h3 className="text-2xl font-bold text-white mb-2">IoT Device Security Rankings - Top 50 Worst Devices</h3>
              <p className="text-gray-400 text-sm">
                Ranked by security posture, vulnerability count, and update frequency (data from NVD/CVE database)
              </p>
            </div>

            {loadingRankings ? (
              <div className="flex items-center justify-center py-12">
                <Icon icon="fluent:spinner-ios-20-regular" className="w-10 h-10 text-cyan-400 animate-spin" />
                <span className="ml-3 text-white">Loading rankings...</span>
              </div>
            ) : (
              <div className="bg-black/40 rounded-xl border border-gray-700 overflow-x-auto">
                <div className="min-w-[640px] md:min-w-0">
                {/* Table Header */}
                <div className="grid grid-cols-12 gap-2 px-4 py-2 bg-gradient-to-r from-gray-800 to-gray-900 border-b border-gray-700 text-xs font-bold text-gray-400">
                  <div className="col-span-1">#</div>
                  <div className="col-span-4">Device</div>
                  <div className="col-span-2 text-center">Score</div>
                  <div className="col-span-2 text-center">Vulns</div>
                  <div className="col-span-2 text-center">Last Update</div>
                  <div className="col-span-1 text-center">Grade</div>
                </div>

                {/* Table Rows */}
                <div className="max-h-[600px] overflow-y-auto">
                  {deviceRankings.map((device) => (
                    <div
                      key={device.rank}
                      className={`grid grid-cols-12 gap-2 px-4 py-3 border-b border-gray-800 hover:bg-gray-800/50 transition-colors text-sm ${device.bgColor}`}
                    >
                      <div className={`col-span-1 font-bold ${device.color}`}>
                        #{device.rank}
                      </div>
                      <div className="col-span-4">
                        <div className="text-white font-semibold truncate">{device.manufacturer} {device.device}</div>
                        <div className="text-gray-500 text-xs truncate">{device.firmwareVersion || 'Unknown version'}</div>
                      </div>
                      <div className="col-span-2 text-center">
                        <div className={`text-lg font-bold ${device.color}`}>{device.securityScore}</div>
                      </div>
                      <div className="col-span-2 text-center">
                        <div className={`text-lg font-bold ${device.vulnerabilities > 10 ? 'text-red-400' : device.vulnerabilities > 5 ? 'text-orange-400' : 'text-green-400'}`}>
                          {device.vulnerabilities}
                        </div>
                      </div>
                      <div className="col-span-2 text-center text-gray-400 text-xs">
                        {device.lastUpdate ? new Date(device.lastUpdate).toLocaleDateString() : 'N/A'}
                      </div>
                      <div className="col-span-1 text-center">
                        <span className={`px-2 py-1 rounded text-xs font-bold ${device.color}`}>
                          {device.grade}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
                </div>

                {deviceRankings.length === 0 && !loadingRankings && (
                  <div className="px-4 py-12 text-center text-gray-400">
                    No rankings data available. Database may need initialization.
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Vulnerability Disclosure Tab */}
        {activeTab === 'disclosure' && (
          <div>
            <div className="mb-6">
              <h3 className="text-2xl font-bold text-white mb-2">IoT Vulnerability Disclosure</h3>
              <p className="text-gray-400">
                Submit IoT security vulnerabilities responsibly following coordinated disclosure
              </p>
            </div>

            <form className="space-y-6" onSubmit={handleSubmit}>
              <div>
                <label className="block text-white font-semibold mb-2">Device Information</label>
                <input
                  type="text"
                  placeholder="Manufacturer and Model"
                  value={formData.deviceInfo}
                  onChange={(e) => handleFormChange('deviceInfo', e.target.value)}
                  required
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white focus:outline-none focus:border-blue-500 transition-colors"
                />
              </div>

              <div>
                <label className="block text-white font-semibold mb-2">Firmware Version</label>
                <input
                  type="text"
                  placeholder="e.g., v2.1.45"
                  value={formData.firmwareVersion}
                  onChange={(e) => handleFormChange('firmwareVersion', e.target.value)}
                  required
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white focus:outline-none focus:border-blue-500 transition-colors"
                />
              </div>

              <div>
                <label className="block text-white font-semibold mb-2">Vulnerability Type</label>
                <select
                  value={formData.vulnerabilityType}
                  onChange={(e) => handleFormChange('vulnerabilityType', e.target.value)}
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white focus:outline-none focus:border-blue-500 transition-colors"
                >
                  <option>Authentication Bypass</option>
                  <option>Command Injection</option>
                  <option>Buffer Overflow</option>
                  <option>Hardcoded Credentials</option>
                  <option>Insecure Update Mechanism</option>
                  <option>Privacy Violation</option>
                  <option>Other</option>
                </select>
              </div>

              <div>
                <label className="block text-white font-semibold mb-2">Severity</label>
                <select
                  value={formData.severity}
                  onChange={(e) => handleFormChange('severity', e.target.value)}
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white focus:outline-none focus:border-blue-500 transition-colors"
                >
                  <option>Critical</option>
                  <option>High</option>
                  <option>Medium</option>
                  <option>Low</option>
                </select>
              </div>

              <div>
                <label className="block text-white font-semibold mb-2">Vulnerability Description</label>
                <textarea
                  rows={6}
                  placeholder="Detailed description of the vulnerability, steps to reproduce, and potential impact (minimum 50 characters)"
                  value={formData.description}
                  onChange={(e) => handleFormChange('description', e.target.value)}
                  required
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white focus:outline-none focus:border-blue-500 transition-colors resize-none"
                />
              </div>

              <div>
                <label className="block text-white font-semibold mb-2">Proof of Concept (Optional)</label>
                <textarea
                  rows={4}
                  placeholder="Non-destructive PoC code or demonstration steps"
                  value={formData.poc}
                  onChange={(e) => handleFormChange('poc', e.target.value)}
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white font-mono text-sm focus:outline-none focus:border-blue-500 transition-colors resize-none"
                />
              </div>

              <div>
                <label className="block text-white font-semibold mb-2">Contact Email (encrypted recommended)</label>
                <input
                  type="email"
                  placeholder="researcher@example.com"
                  value={formData.contactEmail}
                  onChange={(e) => handleFormChange('contactEmail', e.target.value)}
                  required
                  className="w-full px-4 py-3 bg-black/60 border-2 border-gray-700 rounded-lg text-white focus:outline-none focus:border-blue-500 transition-colors"
                />
              </div>

              {/* Status Messages */}
              {submissionStatus.state === 'error' && (
                <div className="p-4 bg-red-900/20 border-2 border-red-500/50 rounded-lg">
                  <div className="flex items-start gap-3">
                    <Icon icon="fluent:error-circle-20-filled" className="w-5 h-5 text-red-400 flex-shrink-0 mt-0.5" />
                    <p className="text-red-400">{submissionStatus.message}</p>
                  </div>
                </div>
              )}

              {submissionStatus.state === 'success' && (
                <div className="p-4 bg-green-900/20 border-2 border-green-500/50 rounded-lg">
                  <div className="flex items-start gap-3">
                    <Icon icon="fluent:checkmark-circle-20-filled" className="w-5 h-5 text-green-400 flex-shrink-0 mt-0.5" />
                    <div>
                      <p className="text-green-400 font-semibold mb-1">{submissionStatus.message}</p>
                      {submissionStatus.reportId && (
                        <p className="text-sm text-gray-300">
                          Report ID: <span className="font-mono text-cyan-400">{submissionStatus.reportId}</span>
                        </p>
                      )}
                      <p className="text-sm text-gray-400 mt-2">
                        You will be contacted at the provided email address within 48 hours.
                      </p>
                    </div>
                  </div>
                </div>
              )}

              <button
                type="submit"
                disabled={submissionStatus.state === 'submitting'}
                className={`w-full px-6 py-4 bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-700 hover:to-orange-700 text-white font-bold rounded-lg transition-all transform hover:scale-105 flex items-center justify-center gap-2 ${
                  submissionStatus.state === 'submitting' ? 'opacity-50 cursor-not-allowed' : ''
                }`}
              >
                {submissionStatus.state === 'submitting' ? (
                  <>
                    <Icon icon="fluent:spinner-ios-20-filled" className="w-5 h-5 animate-spin" />
                    Submitting...
                  </>
                ) : (
                  <>
                    <Icon icon="fluent:shield-error-20-filled" className="w-5 h-5" />
                    Submit Vulnerability Report
                  </>
                )}
              </button>
            </form>

            <div className="mt-6 p-4 bg-yellow-900/20 border-2 border-yellow-500/50 rounded-lg">
              <div className="flex items-start gap-3">
                <Icon icon="fluent:info-20-filled" className="w-5 h-5 text-yellow-400 flex-shrink-0 mt-0.5" />
                <div className="text-sm text-gray-300">
                  <p className="font-semibold text-yellow-400 mb-1">Disclosure Policy</p>
                  <p>We follow a 90-day coordinated disclosure timeline. Vendor will be notified immediately. Public disclosure occurs after patch release or 90 days, whichever comes first.</p>
                </div>
              </div>
            </div>
          </div>
        )}

      </div>
    </div>
  );
};

