import { apiFetch, DEMO_MODE } from '../services/api';

import React, { useState } from 'react';

const severityColors = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
  INFO: '#38bdf8',
  UNKNOWN: '#64748b'
};

function VulnerabilitiesPanel({ data, loading, error, scanId }) {
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [applicabilityFilter, setApplicabilityFilter] = useState('ALL');

  const [mitigations, setMitigations] = useState({});
  const [mitigationLoading, setMitigationLoading] = useState({});
  const [mitigationErrors, setMitigationErrors] = useState({});

  const generateMitigation = async (cveId) => {
    setMitigationLoading((previous) => ({
      ...previous,
      [cveId]: true
    }));

    setMitigationErrors((previous) => ({
      ...previous,
      [cveId]: ''
    }));

    try {

      const scanQuery = scanId
        ? `?scan_id=${encodeURIComponent(scanId)}`
        : '';
      
      const response = await apiFetch(
        `/api/mitigate/${data.ip}/${cveId}${scanQuery}`,
        { method: 'POST' }
      );	    
	    
      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || 'No se pudo generar la mitigación.');
      }

      setMitigations((previous) => ({
        ...previous,
        [cveId]: result
      }));
    } catch (err) {
      setMitigationErrors((previous) => ({
        ...previous,
        [cveId]: err.message || 'Error de conexión con el backend.'
      }));
    } finally {
      setMitigationLoading((previous) => ({
        ...previous,
        [cveId]: false
      }));
    }
  };

  if (loading) {
    return (
      <section className="panel">
        <h2>Vulnerability Management</h2>
        <p>Consultando vulnerabilidades en NVD...</p>
      </section>
    );
  }

  if (error) {
    return (
      <section className="panel">
        <h2>Vulnerability Management</h2>
        <p className="error-message">{error}</p>
      </section>
    );
  }

  if (!data) {
    return (
      <section className="panel">
        <h2>Vulnerability Management</h2>
        <p>No hay datos de vulnerabilidades disponibles.</p>
      </section>
    );
  }

  const vulnerabilities = data.vulnerabilities || [];

  const getSeverity = (vulnerability) => {
    const severity = String(vulnerability.severity || 'UNKNOWN').toUpperCase();
    return severityColors[severity] ? severity : 'UNKNOWN';
  };

  const severityCounts = vulnerabilities.reduce((counts, vulnerability) => {
    const severity = getSeverity(vulnerability);
    counts[severity] = (counts[severity] || 0) + 1;
    return counts;
  }, {});

  const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'];

  const maxSeverityCount = Math.max(
    1,
    ...severityOrder.map((severity) => severityCounts[severity] || 0)
  );

  const filteredVulnerabilities = vulnerabilities.filter((vulnerability) => {
    const severity = getSeverity(vulnerability);
    const applicability = String(
      vulnerability.applicability || 'UNKNOWN'
    ).toUpperCase();

    const matchesSeverity =
      severityFilter === 'ALL' || severity === severityFilter;

    const matchesApplicability =
      applicabilityFilter === 'ALL' ||
      applicability === applicabilityFilter;

    return matchesSeverity && matchesApplicability;
  });

  const badgeStyle = (color) => ({
    display: 'inline-block',
    padding: '4px 9px',
    borderRadius: '6px',
    backgroundColor: `${color}22`,
    color,
    border: `1px solid ${color}66`,
    fontSize: '11px',
    fontWeight: 700,
    whiteSpace: 'nowrap'
  });

  return (
    <section className="panel">
      <h2>Vulnerability Management</h2>

      <div className="statistics-container">
        <div className="statistics-card">
          <h3>{DEMO_MODE ? 'Demo Findings' : 'Total CVEs'}</h3>
          <p>{data.total_cves ?? vulnerabilities.length}</p>
        </div>

        <div className="statistics-card">
          <h3>Applicable</h3>
          <p>{data.applicable_cves ?? 0}</p>
        </div>

        <div className="statistics-card">
          <h3>Unknown</h3>
          <p>{data.unknown_cves ?? 0}</p>
        </div>
      </div>

      {/* CVE severity chart */}
      <div
        style={{
          margin: '20px 0',
          padding: '18px',
          background: '#0b1220',
          border: '1px solid #263449',
          borderRadius: '10px'
        }}
      >
        <h3 style={{ marginTop: 0 }}>CVE by Severity</h3>

        <div style={{ display: 'grid', gap: '12px' }}>
          {severityOrder.map((severity) => {
            const count = severityCounts[severity] || 0;
            const color = severityColors[severity];
            const width = (count / maxSeverityCount) * 100;

            return (
              <div
                key={severity}
                style={{
                  display: 'grid',
                  gridTemplateColumns: '85px 1fr 30px',
                  alignItems: 'center',
                  gap: '10px'
                }}
              >
                <span style={{ color, fontSize: '12px', fontWeight: 600 }}>
                  {severity}
                </span>

                <div
                  style={{
                    height: '10px',
                    background: '#1e293b',
                    borderRadius: '10px',
                    overflow: 'hidden'
                  }}
                >
                  <div
                    style={{
                      width: `${width}%`,
                      height: '100%',
                      background: color,
                      borderRadius: '10px',
                      transition: 'width 0.3s ease'
                    }}
                  />
                </div>

                <span style={{ textAlign: 'right', fontSize: '12px' }}>
                  {count}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Filters */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: '12px',
          margin: '18px 0'
        }}
      >
        <label>
          <span style={{ marginRight: '8px' }}>Severity:</span>
          <select
            value={severityFilter}
            onChange={(event) => setSeverityFilter(event.target.value)}
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info</option>
            <option value="UNKNOWN">Unknown</option>
          </select>
        </label>

        <label>
          <span style={{ marginRight: '8px' }}>Applicability:</span>
          <select
            value={applicabilityFilter}
            onChange={(event) => setApplicabilityFilter(event.target.value)}
          >
            <option value="ALL">All</option>
            <option value="TRUE">TRUE</option>
            <option value="FALSE">FALSE</option>
            <option value="UNKNOWN">UNKNOWN</option>
          </select>
        </label>
      </div>

      <p style={{ fontSize: '12px', color: '#94a3b8' }}>
        Showing {filteredVulnerabilities.length} of {vulnerabilities.length} CVEs
      </p>

      {/* Vulnerability table */}
      <div className="table-container">
        <table className="assets-table">
          <thead>
            <tr>
              <th>{DEMO_MODE ? 'Finding ID' : 'CVE'}</th>
              <th>CVSS</th>
              <th>Severity</th>
              <th>Applicability</th>
              <th>Details</th>
            </tr>
          </thead>

          <tbody>
            {filteredVulnerabilities.map((vulnerability) => {
              const severity = getSeverity(vulnerability);
              const color = severityColors[severity];
              const applicability = String(
                vulnerability.applicability || 'UNKNOWN'
              ).toUpperCase();

              return (
                <tr key={vulnerability.cve_id}>
                  <td>
                    <a
                      href={DEMO_MODE ? undefined : `https://nvd.nist.gov/vuln/detail/${vulnerability.cve_id}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      {vulnerability.cve_id}
                    </a>
                  </td>

                  <td>{vulnerability.cvss_score ?? 'N/A'}</td>

                  <td>
                    <span style={badgeStyle(color)}>
                      {severity}
                    </span>
                  </td>

                  <td>
                    <span
                      style={badgeStyle(
                        applicability === 'TRUE'
                          ? '#22c55e'
                          : applicability === 'FALSE'
                          ? '#64748b'
                          : '#eab308'
                      )}
                    >
                      {applicability}
                    </span>
                  </td>

                  <td>
                    <details>
                      <summary style={{ cursor: 'pointer' }}>View</summary>

                      <div style={{ minWidth: '250px', maxWidth: '600px' }}>
                        <h4>Description</h4>
                        <p>{vulnerability.description}</p>

                        <h4>Discovered Components</h4>
                        {(vulnerability.discovered_through || []).length > 0 ? (
                          <ul>
                            {vulnerability.discovered_through.map((component, index) => (
                              <li key={`${component.port}-${index}`}>
                                {component.product || component.service}
                                {' '}
                                {component.version || 'Version unknown'}
                                {' | Port '}
                                {component.port}
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p>No component details available.</p>
                        )}

                        <h4>CPE Evidence</h4>
                        {(vulnerability.cpe_evidence || []).length > 0 ? (
                          <ul>
                            {vulnerability.cpe_evidence.map((evidence, index) => (
                              <li key={index}>
                                <code>{evidence.criteria}</code>
                                {' | Result: '}
                                {evidence.result}
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p>No CPE evidence available.</p>
                        )}

                        <h4>Confirmed Components</h4>
                        {(vulnerability.cpe_confirmed_components || []).length > 0 ? (
                          <ul>
                            {vulnerability.cpe_confirmed_components.map((component, index) => (
                              <li key={index}>
                                <code>{component.criteria}</code>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p>No confirmed CPE components.</p>
                        )}

                        <h4>References</h4>
                        {(vulnerability.references || []).length > 0 ? (
                          <ul>
                            {vulnerability.references.map((reference, index) => (
                              <li key={index}>
                                <a
                                  href={reference}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                >
                                  {reference}
                                </a>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p>No references available.</p>
                        )}

                        <div
                          style={{
                            marginTop: '20px',
                            paddingTop: '16px',
                            borderTop: '1px solid #263449'
                          }}
                        >
                          <button
                            type="button"
                            onClick={() => generateMitigation(vulnerability.cve_id)}
                            disabled={mitigationLoading[vulnerability.cve_id]}
                            style={{
                              padding: '10px 14px',
                              borderRadius: '7px',
                              border: '1px solid #3b82f6',
                              background: mitigationLoading[vulnerability.cve_id]
                                ? '#334155'
                                : '#2563eb',
                              color: '#ffffff',
                              cursor: mitigationLoading[vulnerability.cve_id]
                                ? 'wait'
                                : 'pointer',
                              fontWeight: 600
                            }}
                          >
                            {mitigationLoading[vulnerability.cve_id]
                              ? 'Generating with Mistral...'
                              : (DEMO_MODE ? 'View Mitigation Example' : 'Generate Mitigation')}
                          </button>

                          {mitigationErrors[vulnerability.cve_id] && (
                            <p style={{ color: '#ef4444' }}>
                              {mitigationErrors[vulnerability.cve_id]}
                            </p>
                          )}

                          {mitigations[vulnerability.cve_id] && (
                            <div
                              style={{
                                marginTop: '14px',
                                padding: '14px',
                                borderRadius: '8px',
                                background: '#111827',
                                border: '1px solid #334155'
                              }}
                            >
                              <h4 style={{ marginTop: 0 }}>
                                AI Mitigation Recommendation
                              </h4>
                              <p
                                style={{
                                  whiteSpace: 'pre-wrap',
                                  lineHeight: 1.6
                                }}
                              >
                                {mitigations[vulnerability.cve_id].mitigation}
                              </p>
                              <p
                                style={{
                                  color: '#fbbf24',
                                  fontSize: '12px'
                                }}
                              >
                                {mitigations[vulnerability.cve_id].notice}
                              </p>
                            </div>
                          )}
                        </div>
                      </div>
                    </details>
                  </td>
                </tr>
              );
            })}

            {filteredVulnerabilities.length === 0 && (
              <tr>
                <td colSpan="5">
                  No vulnerabilities match the selected filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export default VulnerabilitiesPanel;

