import { apiFetch, DEMO_MODE } from '../services/api';

import React, { useEffect, useState } from 'react';
import Sidebar from './Sidebar';
import Header from './Header';
import StatisticsCard from './StatisticsCard';
import AssetsTable from './AssetsTable';
import RecentScans from './RecentScans';
import VulnerabilitiesPanel from './VulnerabilitiesPanel';



function Dashboard() {
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [scans, setScans] = useState([]);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState('');

  // Vacío representa el XML histórico.
  const [selectedScanId, setSelectedScanId] = useState('');

  const [vulnerabilityData, setVulnerabilityData] = useState(null);
  const [vulnerabilityLoading, setVulnerabilityLoading] = useState(false);
  const [vulnerabilityError, setVulnerabilityError] = useState('');
  const [newScanIp, setNewScanIp] = useState('');
  const [scanSubmitting, setScanSubmitting] = useState(false);
  const [scanActionError, setScanActionError] = useState('');
  // Cargar los escaneos Live registrados.
  useEffect(() => {
    const fetchScans = async () => {
      try {
        const response = await apiFetch(`/api/scans`);

        if (!response.ok) {
          throw new Error(`Error HTTP: ${response.status}`);
        }

        const data = await response.json();
        setScans(data.scans || []);
        setScansError('');
      } catch (err) {
        console.error('Error consultando escaneos:', err);
        setScansError('No se pudieron cargar los escaneos.');
      } finally {
        setScansLoading(false);
      }
    };

    fetchScans();
  }, []);

  // Cargar activos según el escaneo seleccionado.
  useEffect(() => {
    const fetchAssets = async () => {
      setLoading(true);
      setError('');
      setAssets([]);
      setVulnerabilityData(null);

      try {
        const query = selectedScanId
          ? `?scan_id=${encodeURIComponent(selectedScanId)}`
          : '';

        const response = await apiFetch(
          `/api/assets${query}`
        );

        if (!response.ok) {
          throw new Error(`Error HTTP: ${response.status}`);
        }

        const data = await response.json();
        setAssets(data.assets || []);
      } catch (err) {
        console.error('Error consultando activos:', err);
        setError('No se pudieron cargar los activos desde la API.');
      } finally {
        setLoading(false);
      }
    };

    fetchAssets();
  }, [selectedScanId]);

  // Identificar el activo que se analizará.
  const targetIp =
    assets[0]?.ip;

  // Consultar vulnerabilidades usando el mismo escaneo.
  useEffect(() => {
    if (loading) return;

    if (!targetIp) {
      setVulnerabilityData(null);
      setVulnerabilityLoading(false);
      setVulnerabilityError('No hay activos disponibles para analizar.');
      return;
    }

    const fetchVulnerabilities = async () => {
      setVulnerabilityLoading(true);
      setVulnerabilityError('');
      setVulnerabilityData(null);

      try {
        const query = selectedScanId
          ? `?scan_id=${encodeURIComponent(selectedScanId)}`
          : '';

        const response = await apiFetch(
          `/api/vulnerabilities/${targetIp}${query}`
        );

        if (!response.ok) {
          throw new Error(`Error HTTP: ${response.status}`);
        }

        const data = await response.json();
        setVulnerabilityData(data);
      } catch (err) {
        console.error('Error consultando vulnerabilidades:', err);
        setVulnerabilityError(
          'No se pudieron cargar las vulnerabilidades desde NVD.'
        );
      } finally {
        setVulnerabilityLoading(false);
      }
    };

    fetchVulnerabilities();
  }, [selectedScanId, targetIp, loading]);


  const handleStartScan = async () => {
    setScanSubmitting(true);
    setScanActionError('');
  
    try {
      const response = await apiFetch(`/api/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          target_ip: newScanIp.trim()
        })
      });
  
      const result = await response.json();
  
      if (!response.ok) {
        throw new Error(result.detail || 'No se pudo ejecutar Nmap.');
      }
  
      // Actualizar historial de escaneos.
      const scansResponse = await apiFetch(`/api/scans`);
  
      if (!scansResponse.ok) {
        throw new Error('El escaneo terminó, pero no se pudo actualizar el historial.');
      }
  
      const scansData = await scansResponse.json();
  
      setScans(scansData.scans || []);
  
      // Seleccionar automáticamente el nuevo escaneo.
      setSelectedScanId(result.scan_id);
  
    } catch (err) {
      console.error('Error ejecutando Live Scan:', err);
      setScanActionError(err.message);
    } finally {
      setScanSubmitting(false);
    }
  };	
	
  const totalServices = assets.reduce(
    (total, asset) => total + (asset.open_ports || 0),
    0
  );

  const totalScans = scans.length + 1;

  return (
    <div className="dashboard">
      <Sidebar />

      <main className="main-content">
        <Header />

        <div className="content">
          <h2>Security Overview</h2>

          {DEMO_MODE && (
            <div style={{
              padding: '14px',
              marginBottom: '20px',
              border: '1px solid #38bdf8',
              borderRadius: '8px',
              color: '#38bdf8',
              background: '#0b1220'
            }}>
              <strong>DEMO MODE</strong>
              {' — '}Simulated data. No real scans or AI requests.
            </div>
          )}

          {/* Selector de escaneo */}
          <section className="panel">
            <h2>Scan Selection</h2>

            <label htmlFor="scan-selector">
              Select scan source:
            </label>

            <select
              id="scan-selector"
              value={selectedScanId}
              onChange={(event) =>
                setSelectedScanId(event.target.value)
              }
              disabled={scansLoading}
              style={{
                display: 'block',
                width: '100%',
                maxWidth: '450px',
                marginTop: '10px',
                padding: '10px',
                borderRadius: '6px',
                background: '#0b1220',
                color: '#ffffff',
                border: '1px solid #263449'
              }}
            >
              <option value="">Historical Scan</option>

              {scans.map((scan) => (
                <option key={scan.scan_id} value={scan.scan_id}>
                  {DEMO_MODE ? 'Demo Scan' : 'Live Scan'} | {scan.ip} | {scan.started_at}
                </option>
              ))}
            </select>

            {scansError && (
              <p className="error-message">{scansError}</p>
            )}

            <div style={{ marginTop: '18px' }}>
              <h3>New Live Scan</h3>

              <input
                type="text"
                value={newScanIp}
                onChange={(event) => setNewScanIp(event.target.value)}
                placeholder="Target IP address"
                disabled={DEMO_MODE || scanSubmitting}
                style={{
                  padding: '10px',
                  borderRadius: '6px',
                  background: '#0b1220',
                  color: '#ffffff',
                  border: '1px solid #263449',
                  marginRight: '10px'
                }}
              />

              <button
                onClick={handleStartScan}
                disabled={DEMO_MODE || scanSubmitting || !newScanIp.trim()}
              >
                {DEMO_MODE ? 'Live Scan Disabled' : (scanSubmitting ? 'Scanning...' : 'Start Nmap Scan')}
              </button>

              {scanActionError && (
                <p className="error-message">{scanActionError}</p>
              )}
            </div>
	    <p>
              Selected source:{' '}
              <strong>
                {DEMO_MODE ? 'Simulated Scan' : (selectedScanId ? 'Live Scan' : 'Historical Scan')}
              </strong>
            </p>
          </section>

          <div className="statistics-container">
            <StatisticsCard
              title="Total Assets"
              value={loading ? '...' : assets.length}
              icon="🖥️"
              trend="neutral"
            />

            <StatisticsCard
              title="Open Services"
              value={loading ? '...' : totalServices}
              icon="🌐"
              trend="neutral"
            />

            <StatisticsCard
              title="Vulnerabilities"
              value={
                vulnerabilityLoading
                  ? '...'
                  : vulnerabilityData?.applicable_cves ?? 0
              }
              icon="🛡️"
              trend="neutral"
            />

            <StatisticsCard
              title="Scans"
              value={scansLoading ? '...' : totalScans}
              icon="🔍"
              trend="neutral"
            />
          </div>

          <section className="panel">
            <h2>Discovered Assets</h2>

            {loading && <p>Consultando activos en FastAPI...</p>}

            {error && (
              <p className="error-message">{error}</p>
            )}

            {!loading && !error && (
              <AssetsTable
                assets={assets}
                scanId={selectedScanId || null}
              />		    
            )}
          </section>

          <VulnerabilitiesPanel
            key={selectedScanId || 'historical'}
            data={vulnerabilityData}
            loading={vulnerabilityLoading}
            error={vulnerabilityError}
            scanId={selectedScanId || null}
          />

          <section className="panel">
	    <RecentScans
              scans={scans}
              selectedScanId={selectedScanId}
              onSelectScan={setSelectedScanId}
            />
          </section>
        </div>
      </main>
    </div>
  );
}

export default Dashboard;

