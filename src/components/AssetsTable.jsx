import { apiFetch, DEMO_MODE } from '../services/api';

import React, { useEffect, useState } from 'react';
function AssetsTable({ assets = [], scanId = null }) {	
  const [searchTerm, setSearchTerm] = useState('');
  const [filterStatus, setFilterStatus] = useState('all');
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  useEffect(() => {
    setSelectedAsset(null);
    setAiAnalysis('');
  }, [scanId]);	
  const filteredAssets = assets.filter((asset) => {
    const search = searchTerm.toLowerCase();

    const matchesSearch =
      String(asset.hostname ?? '').toLowerCase().includes(search) ||
      String(asset.ip ?? '').toLowerCase().includes(search) ||
      (typeof asset.os === 'string' ? asset.os : asset.os?.name ?? '').toLowerCase().includes(search);
    const matchesStatus =
      filterStatus === 'all' ||
      String(asset.status ?? '').toLowerCase() === filterStatus;

    return matchesSearch && matchesStatus;
  });

  const handleAnalyze = async () => {
    if (!selectedAsset) return;
  
    setAnalyzing(true);
    setAiAnalysis('');
  
    try {
      const scanQuery = scanId
        ? `?scan_id=${encodeURIComponent(scanId)}`
        : '';
  
      const response = await apiFetch(
        `/api/analyze/${selectedAsset.ip}${scanQuery}`,
        { method: 'POST' }
      );
  
      const data = await response.json();
  
      if (!response.ok) {
        throw new Error(data.detail || 'Error al analizar el activo');
      }
  
      setAiAnalysis(data.analysis);
  
    } catch (error) {
      setAiAnalysis(`Error: ${error.message}`);
    } finally {
      setAnalyzing(false);
    }
  };
	
  const totalAssets = assets.length;
  const filteredTotalAssets = filteredAssets.length;

  return (
    <div className="table-container">
      <input
        type="text"
        placeholder="Buscar por hostname, IP o sistema operativo..."
        value={searchTerm}
        onChange={(e) => setSearchTerm(e.target.value)}
      />

      <select
        value={filterStatus}
        onChange={(e) => setFilterStatus(e.target.value)}
      >
        <option value="all">Todos</option>
        <option value="online">Online</option>
        <option value="offline">Offline</option>
      </select>

      <table className="assets-table">
        <thead>
          <tr>
            <th>Hostname</th>
            <th>IP Address</th>
            <th>Operating System</th>
            <th>Open Ports</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>

        <tbody>
          {filteredAssets.length > 0 ? (
            filteredAssets.map((asset) => (
              <tr key={asset.id}>
                <td>{asset.hostname || 'No identificado'}</td>
                <td>{asset.ip}</td>
                <td>
                  {typeof asset.os === 'string'
                    ? asset.os
                    : asset.os?.name || 'No identificado'}
                </td>		    
                <td>
                  <span className="port-count">
                    {asset.open_ports ?? 0} abiertos
                  </span>
                </td>
                <td>
                  <span className={`status ${(asset.status || '').toLowerCase()}`}>
                    {asset.status}
                  </span>
                </td>
                <td>
                  <button
                    className="details-button"
                    onClick={() => {
                      setSelectedAsset(asset);
                      setAiAnalysis('');
                    }}		    
                  >
                    Ver detalles
                  </button>
                </td>
              </tr>
            ))
          ) : (
            <tr>
              <td colSpan="6">No se encontraron activos</td>
            </tr>
          )}
        </tbody>
      </table>

      <div className="filter-info">
        Mostrando {filteredTotalAssets} de {totalAssets} activos
      </div>

      {selectedAsset && (
        <section className="asset-details">
          <div className="asset-details-header">
            <div>
              <h3>Asset Details</h3>
              <p>IP: {selectedAsset.ip}</p>
            </div>

            <button
              className="close-details"
              onClick={() => {
                setSelectedAsset(null);
                setAiAnalysis('');
              }}	      
            >
              Cerrar
            </button>
          </div>

          <div className="asset-summary">
            <span>
              <strong>Hostname:</strong> {selectedAsset.hostname}
            </span>
            <span>
              <strong>Estado:</strong> {selectedAsset.status}
            </span>
            <span>
              <strong>Puertos abiertos:</strong> {selectedAsset.open_ports}
            </span>
          </div>

          <h4>Detected Services</h4>
          <div className="ai-analysis-section">
            <button
              className="details-button"
              onClick={handleAnalyze}
              disabled={analyzing}
            >
              {DEMO_MODE
                ? 'View AI Analysis Example'
                : (analyzing ? 'Analizando con Mistral...' : 'Analyze with AI')}
            </button>
          
            {analyzing && (
              <p> {DEMO_MODE ? 'Cargando ejemplo...' : 'Mistral está analizando los servicios detectados. Espera...'}</p>
            )}
          
            {aiAnalysis && (
              <div className="ai-analysis-result">
                <h4>AI Security Analysis</h4>
                <pre>{aiAnalysis}</pre>
              </div>
            )}
          </div>
          <div className="services-table-container">
            <table className="assets-table services-table">
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th>Service</th>
                  <th>Product</th>
                  <th>Version</th>
                  <th>State</th>
                </tr>
              </thead>

              <tbody>
                {(selectedAsset.ports || [])
                  .filter((port) => port.state === 'open')
                  .map((port) => (
                    <tr key={`${port.protocol}-${port.port}`}>
                      <td>{port.port}</td>
                      <td>{port.protocol}</td>
                      <td>{port.service || 'Unknown'}</td>
                      <td>{port.product || 'Unknown'}</td>
                      <td>{port.version || 'Unknown'}</td>
                      <td>
                        <span className="status online">
                          {port.state}
                        </span>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

export default AssetsTable;

