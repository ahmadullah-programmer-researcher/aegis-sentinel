import {
  AlertItem,
  IncidentItem,
  MlMetrics,
  TelemetryIngestPayload,
  TelemetryIngestResponse,
} from '../types/security';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');
const TOKEN_KEY = 'aegis_access_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function requestJson<T>(path: string, init: RequestInit = {}, token?: string | null): Promise<T> {
  const activeToken = token ?? getStoredToken();
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> || {}),
  };
  if (activeToken) {
    headers['Authorization'] = `Bearer ${activeToken}`;
  }
  if (!(init.body instanceof FormData) && !headers['Content-Type'] && init.body) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`${res.status} ${res.statusText}${text ? `: ${text}` : ''}`);
  }
  return res.json() as Promise<T>;
}

export async function login(email: string, password: string): Promise<{ access_token: string; role?: string; email?: string }> {
  const data = await requestJson<{ access_token: string; role?: string; email?: string }>(
    '/api/v1/auth/login',
    {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    },
    null
  );
  setStoredToken(data.access_token);
  return data;
}

export async function checkHealth(): Promise<{ status: string; ml_model_version?: string }> {
  return requestJson('/api/v1/health', {}, null);
}

export async function fetchOverview(): Promise<Record<string, unknown>> {
  return requestJson('/api/v1/analytics/overview');
}

export async function fetchAlerts(): Promise<AlertItem[]> {
  const data = await requestJson<AlertItem[] | { items?: AlertItem[] }>('/api/v1/alerts');
  return Array.isArray(data) ? data : (data.items ?? []);
}

export async function updateAlertStatus(alertId: string, status: string): Promise<AlertItem> {
  return requestJson<AlertItem>(`/api/v1/alerts/${alertId}`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
}

export async function fetchIncidents(): Promise<IncidentItem[]> {
  const data = await requestJson<IncidentItem[] | { items?: IncidentItem[] }>('/api/v1/incidents');
  return Array.isArray(data) ? data : (data.items ?? []);
}

export async function createIncident(title: string, severity: string, summary: string): Promise<IncidentItem> {
  return requestJson<IncidentItem>('/api/v1/incidents', {
    method: 'POST',
    body: JSON.stringify({ title, severity, summary }),
  });
}

export async function addIncidentNote(incidentId: string, body: string): Promise<IncidentItem> {
  return requestJson<IncidentItem>(`/api/v1/incidents/${incidentId}/notes`, {
    method: 'POST',
    body: JSON.stringify({ note: body, body }),
  });
}

export async function ingestTelemetry(payload: TelemetryIngestPayload): Promise<TelemetryIngestResponse> {
  return requestJson<TelemetryIngestResponse>('/api/v1/telemetry/ingest', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function uploadPcap(file: File): Promise<Record<string, unknown>> {
  const form = new FormData();
  form.append('file', file);
  return requestJson<Record<string, unknown>>('/api/v1/telemetry/upload-pcap', {
    method: 'POST',
    body: form,
  });
}

export async function fetchMlMetrics(): Promise<MlMetrics> {
  return requestJson<MlMetrics>('/api/v1/ml/metrics');
}

export async function downloadReport(format: 'csv' | 'json'): Promise<string> {
  const token = getStoredToken();
  const res = await fetch(`${API_BASE}/api/v1/reports/export?format=${format}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) {
    throw new Error(`Export failed: ${res.status}`);
  }
  return res.text();
}

export const SAMPLE_ALERTS: AlertItem[] = [
  {
    id: 'alt-sample-1',
    alert_code: 'ALT-930C5756',
    title: 'Asymmetric Outbound Data Transfer (Possible Exfiltration)',
    threat_category: 'Data Exfiltration',
    severity: 'Critical',
    status: 'open',
    src_ip: '10.24.8.14',
    dst_ip: '198.51.100.42',
    dst_port: 443,
    protocol: 'TCP',
    detection_method: 'statistical_volume',
    confidence_score: 0.86,
    mitre_tactic: 'Exfiltration',
    mitre_technique: 'T1041',
    evidence: { outbound_bytes: 820000, inbound_bytes: 210, fwd_bwd_ratio: 3886.26 },
    recommended_steps: [
      'Verify business justification for large outbound transfer from 10.24.8.14 to 198.51.100.42.',
      'Inspect proxy/TLS SNI metadata and endpoint DLP telemetry.',
    ],
    detected_at: '2026-12-09T12:48:57Z',
  },
  {
    id: 'alt-sample-2',
    alert_code: 'ALT-B72AD335',
    title: 'Communication with Known Threat Indicator (198.51.100.42)',
    threat_category: 'Threat Intel: Known C2 Infrastructure',
    severity: 'Critical',
    status: 'investigating',
    src_ip: '10.24.8.14',
    dst_ip: '198.51.100.42',
    dst_port: 443,
    protocol: 'TCP',
    detection_method: 'threat_intelligence',
    confidence_score: 0.92,
    mitre_tactic: 'Command and Control',
    mitre_technique: 'T1071.001',
    evidence: { matched_indicator: '198.51.100.42', intel_source: 'Aegis-Curated-Feed' },
    recommended_steps: [
      'Validate indicator freshness and rule out shared CDN/cloud hosting false positives.',
      'Isolate or quarantine 10.24.8.14 via approved incident response playbook if confirmed malicious.',
    ],
    detected_at: '2026-12-09T12:48:57Z',
  },
  {
    id: 'alt-sample-3',
    alert_code: 'ALT-4418C019',
    title: 'High-Rate Internal SYN Scan Sweep',
    threat_category: 'Reconnaissance',
    severity: 'High',
    status: 'open',
    src_ip: '172.16.5.99',
    dst_ip: '10.0.0.10',
    dst_port: 445,
    protocol: 'TCP',
    detection_method: 'ml_flow_classifier',
    confidence_score: 0.79,
    mitre_tactic: 'Discovery',
    mitre_technique: 'T1046',
    evidence: { syn_count: 148, ports_touched: 24, duration_sec: 1.2 },
    recommended_steps: [
      'Check whether 172.16.5.99 is an authorized vulnerability scanner.',
      'Rate-limit or block lateral scanning if unauthorized.',
    ],
    detected_at: '2026-12-09T12:41:12Z',
  },
];

export const SAMPLE_INCIDENTS: IncidentItem[] = [
  {
    id: 'inc-104',
    title: 'Host 10.24.8.14 Beaconing & Outbound Staging to 198.51.100.42',
    severity: 'Critical',
    status: 'active',
    created_at: '2026-12-09T12:49:10Z',
    summary: 'Correlated outbound TLS flow spike (820 KB in 0.35s) with C2 indicator hit.',
    notes: [
      {
        author: 'analyst@soc',
        body: 'Pulled process tree on 10.24.8.14; checking outbound socket owner.',
        created_at: '2026-12-09T12:52:00Z',
      },
    ],
  },
];

export const SAMPLE_ML_METRICS: MlMetrics = {
  model_version: 'v1.0.0',
  trained_at_utc: '2026-12-09T12:24:19Z',
  dataset_source: 'synthetic_verification_baseline',
  train_samples: 2250,
  test_samples: 750,
  precision: 1.0,
  recall: 1.0,
  f1_score: 1.0,
  roc_auc: 1.0,
  false_positive_rate: 0.0,
  false_negative_rate: 0.0,
  avg_inference_latency_ms: 0.0749,
  throughput_flows_per_sec: 13351.0,
  top_features: {
    packets_per_sec: 0.20681,
    bytes_per_sec: 0.17396,
    syn_count: 0.15456,
    rst_count: 0.1346,
    fwd_packets: 0.12176,
    bwd_bytes: 0.06671,
  },
};
