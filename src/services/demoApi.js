const services = [
  {
    port: 80,
    protocol: 'tcp',
    state: 'open',
    service: 'http',
    product: 'Demo HTTP Server',
    version: '1.0',
    cpe: ['cpe:/a:demo:http_server:1.0']
  },
  {
    port: 22,
    protocol: 'tcp',
    state: 'open',
    service: 'ssh',
    product: 'Demo SSH Service',
    version: '2.0',
    cpe: ['cpe:/a:demo:ssh_service:2.0']
  }
];

const webAsset = {
  id: 'demo-web',
  hostname: 'demo-web-server',
  ip: '192.0.2.10',
  status: 'Online',
  os: { name: 'Linux (simulated)' },
  open_ports: services.length,
  ports: services
};

const offlineAsset = {
  id: 'demo-offline',
  hostname: 'demo-offline-server',
  ip: '192.0.2.20',
  status: 'Offline',
  os: { name: null },
  open_ports: 0,
  ports: []
};

const scans = [
  {
    scan_id: 'demo-online',
    ip: webAsset.ip,
    status: 'completed',
    started_at: '2026-12-20T14:00:00Z',
    finished_at: '2026-12-20T14:00:15Z',
    duration_seconds: 15
  },
  {
    scan_id: 'demo-offline',
    ip: offlineAsset.ip,
    status: 'completed',
    started_at: '2026-12-20T13:00:00Z',
    finished_at: '2026-12-20T13:00:03Z',
    duration_seconds: 3
  }
];

function finding(id, score, severity, applicability, port, description) {
  const component = services.find(s => s.port === port);

  return {
    cve_id: id,
    cvss_score: score,
    severity,
    applicability,
    description,
    discovered_through: [component],
    cpe_evidence: [
      {
        criteria: component.cpe[0],
        result: applicability
      }
    ],
    cpe_confirmed_components:
      applicability === 'TRUE'
        ? [{ criteria: component.cpe[0] }]
        : [],
    references: []
  };
}

const findings = [
  finding(
    'DEMO-001', 9.8, 'CRITICAL', 'TRUE', 80,
    'Hallazgo ficticio: versión HTTP potencialmente afectada.'
  ),
  finding(
    'DEMO-002', 8.1, 'HIGH', 'TRUE', 22,
    'Hallazgo ficticio: configuración SSH que requiere revisión.'
  ),
  finding(
    'DEMO-003', 5.3, 'MEDIUM', 'UNKNOWN', 80,
    'Hallazgo ficticio: evidencia insuficiente para validar aplicabilidad.'
  )
];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json'
    }
  });
}

export async function demoFetch(path, options = {}) {
  const url = new URL(path, 'https://demo.invalid');
  const route = url.pathname;
  const method = (options.method || 'GET').toUpperCase();
  const scanId = url.searchParams.get('scan_id');

  if (route === '/api/scans' && method === 'GET') {
    return json({
      total: scans.length,
      scans
    });
  }

  if (route === '/api/scan' && method === 'POST') {
    return json({
      detail: 'Los escaneos reales están deshabilitados en Demo Mode.'
    }, 403);
  }

  if (scanId && !scans.some(s => s.scan_id === scanId)) {
    return json({ detail: 'Escaneo no encontrado' }, 404);
  }

  const asset =
    scanId === 'demo-offline' ? offlineAsset : webAsset;

  if (route === '/api/assets' && method === 'GET') {
    return json({
      scan_id: scanId || 'historical',
      source: 'demo',
      total: 1,
      assets: [asset]
    });
  }

  if (
    route === `/api/vulnerabilities/${asset.ip}` &&
    method === 'GET'
  ) {
    const vulnerabilities =
      asset.status === 'Online' ? findings : [];

    return json({
      ip: asset.ip,
      total_cves: vulnerabilities.length,
      applicable_cves: vulnerabilities.filter(
        v => v.applicability === 'TRUE'
      ).length,
      unknown_cves: vulnerabilities.filter(
        v => v.applicability === 'UNKNOWN'
      ).length,
      vulnerabilities,
      demo: true
    });
  }

  if (
    route === `/api/analyze/${asset.ip}` &&
    method === 'POST'
  ) {
    if (asset.status === 'Offline') {
      return json({
        detail: 'El activo simulado está offline.'
      }, 409);
    }

    return json({
      ip: asset.ip,
      model: 'demo-predefined',
      analysis: [
        'DEMO MODE — Análisis predefinido.',
        '',
        'Se identificaron dos servicios simulados.',
        '',
        'Prioridades:',
        '1. Verificar las versiones de los productos.',
        '2. Revisar la exposición de HTTP y SSH.',
        '3. Validar los hallazgos mediante evidencia adicional.',
        '4. Aplicar actualizaciones y restricciones de acceso.',
        '',
        'Este resultado no fue generado por un LLM en tiempo real.'
      ].join('\n')
    });
  }

  if (method === 'POST' && asset.status === 'Online') {
    const match = findings.find(
      v => route === `/api/mitigate/${asset.ip}/${v.cve_id}`
    );

    if (match) {
      return json({
        cve_id: match.cve_id,
        mitigation: [
          'Recomendación simulada:',
          '1. Verificar el producto y su versión.',
          '2. Consultar los avisos oficiales del fabricante.',
          '3. Evaluar actualizaciones disponibles.',
          '4. Restringir accesos innecesarios.',
          '5. Validar los cambios en un entorno de pruebas.'
        ].join('\n'),
        notice: 'Ejemplo predefinido. No se ha ejecutado ninguna acción.'
      });
    }
  }

  return json({
    detail: 'Endpoint no disponible en Demo Mode.'
  }, 404);
}
