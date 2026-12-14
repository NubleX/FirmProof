import { Icon } from '@iconify/react';
import React, { useState } from 'react';
import { Ledger } from './Ledger';

interface IoTSecurityProps {
  className?: string;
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
            <Ledger />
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

