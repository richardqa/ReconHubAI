
import React from 'react';

function RecentScans({ scans = [], selectedScanId, onSelectScan }) {
  return (
    <section className="recent-scans">
      <h2>Recent Scans</h2>

      {scans.length === 0 ? (
        <p>No hay escaneos Live registrados.</p>
      ) : (
        <div>
          {scans.map((scan) => (
            <div
              key={scan.scan_id}
              style={{
                padding: '15px',
                marginBottom: '12px',
                border: '1px solid #263449',
                borderRadius: '8px',
                background:
                  selectedScanId === scan.scan_id
                    ? '#1e293b'
                    : '#0b1220'
              }}
            >
              <h3>Live Scan: {scan.ip}</h3>

              <p>
                <strong>Scan ID:</strong> {scan.scan_id}
              </p>

              <p>
                <strong>Started:</strong> {scan.started_at}
              </p>

              <p>
                <strong>Duration:</strong>{' '}
                {scan.duration_seconds} seconds
              </p>

              <p>
                <strong>Status:</strong> {scan.status}
              </p>

              <button
                onClick={() => onSelectScan(scan.scan_id)}
                disabled={selectedScanId === scan.scan_id}
              >
                {selectedScanId === scan.scan_id
                  ? 'Currently Selected'
                  : 'Load Scan'}
              </button>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export default RecentScans;

