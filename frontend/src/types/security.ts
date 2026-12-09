export type ThemeMode = 'night' | 'day';

export type NavTab = 'triage' | 'telemetry' | 'incidents' | 'ml';

export type AlertStatus = 'open' | 'acknowledged' | 'investigating' | 'resolved' | 'false_positive';

export interface AlertItem {
  id: string;
  alert_code: string;
  title: string;
  threat_category: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | string;
  status: AlertStatus | string;
  src_ip: string;
  dst_ip: string;
  dst_port?: number;
  protocol?: string;
  detection_method?: string;
  confidence_score: number;
  mitre_tactic?: string;
  mitre_technique?: string;
  evidence?: Record<string, unknown>;
  recommended_steps?: string[];
  assigned_to?: string | null;
  detected_at: string;
}

export interface IncidentNote {
  id?: string;
  author?: string;
  body: string;
  created_at?: string;
}

export interface IncidentItem {
  id: string;
  title: string;
  severity: string;
  status: string;
  created_at: string;
  summary?: string;
  notes?: IncidentNote[];
}

export interface MlMetrics {
  model_version: string;
  trained_at_utc?: string;
  dataset_source?: string;
  train_samples?: number;
  test_samples?: number;
  precision?: number;
  recall?: number;
  f1_score?: number;
  roc_auc?: number;
  false_positive_rate?: number;
  false_negative_rate?: number;
  avg_inference_latency_ms?: number;
  throughput_flows_per_sec?: number;
  top_features?: Record<string, number>;
}

export interface TelemetryIngestPayload {
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  fwd_packets: number;
  bwd_packets: number;
  fwd_bytes: number;
  bwd_bytes: number;
  duration_sec: number;
  syn_count: number;
  ack_count: number;
  psh_count: number;
}

export interface TelemetryIngestResponse {
  connection_id: string;
  is_suspicious: boolean;
  alerts_generated: Array<{
    alert_code: string;
    title: string;
    severity: string;
    threat_category: string;
    src_ip: string;
    dst_ip: string;
    confidence_score: number;
    detected_at: string;
  }>;
}
