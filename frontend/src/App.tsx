import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileUp,
  KeyRound,
  Moon,
  RefreshCw,
  Search,
  Send,
  Shield,
  Sun,
  Terminal,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  addIncidentNote,
  checkHealth,
  createIncident,
  downloadReport,
  fetchAlerts,
  fetchIncidents,
  fetchMlMetrics,
  fetchOverview,
  getStoredToken,
  ingestTelemetry,
  login,
  SAMPLE_ALERTS,
  SAMPLE_INCIDENTS,
  SAMPLE_ML_METRICS,
  setStoredToken,
  updateAlertStatus,
  uploadPcap,
} from './services/api';
import {
  AlertItem,
  IncidentItem,
  MlMetrics,
  NavTab,
  TelemetryIngestPayload,
  ThemeMode,
} from './types/security';

const THEME_KEY = 'aegis_theme_mode';

function severityRank(sev: string): number {
  switch (sev) {
    case 'Critical':
      return 4;
    case 'High':
      return 3;
    case 'Medium':
      return 2;
    default:
      return 1;
  }
}

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem(THEME_KEY);
    return saved === 'day' || saved === 'night' ? saved : 'night';
  });

  const [tab, setTab] = useState<NavTab>('triage');
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [modelVersion, setModelVersion] = useState<string>('v1.0.0');
  const [token, setToken] = useState<string | null>(() => getStoredToken());
  const [email, setEmail] = useState<string>('admin@aegissentinel.local');
  const [password, setPassword] = useState<string>('Admin@Aegis2026!');
  const [authBusy, setAuthBusy] = useState<boolean>(false);

  const [alerts, setAlerts] = useState<AlertItem[]>(SAMPLE_ALERTS);
  const [incidents, setIncidents] = useState<IncidentItem[]>(SAMPLE_INCIDENTS);
  const [mlMetrics, setMlMetrics] = useState<MlMetrics>(SAMPLE_ML_METRICS);
  const [overview, setOverview] = useState<Record<string, unknown> | null>(null);

  const [selectedAlertId, setSelectedAlertId] = useState<string>(SAMPLE_ALERTS[0].id);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');

  const [banner, setBanner] = useState<{ kind: 'ok' | 'warn'; text: string } | null>(null);
  const [loadingData, setLoadingData] = useState<boolean>(false);

  // Telemetry form state
  const [telemetryForm, setTelemetryForm] = useState<TelemetryIngestPayload>({
    src_ip: '10.24.8.14',
    dst_ip: '198.51.100.42',
    src_port: 54120,
    dst_port: 443,
    protocol: 'TCP',
    fwd_packets: 620,
    bwd_packets: 3,
    fwd_bytes: 820000,
    bwd_bytes: 210,
    duration_sec: 0.35,
    syn_count: 1,
    ack_count: 615,
    psh_count: 410,
  });
  const [ingestResult, setIngestResult] = useState<string>('');
  const [pcapFile, setPcapFile] = useState<File | null>(null);
  const [pcapResult, setPcapResult] = useState<string>('');

  // Incident form state
  const [newIncTitle, setNewIncTitle] = useState<string>('');
  const [newIncSeverity, setNewIncSeverity] = useState<string>('High');
  const [newIncSummary, setNewIncSummary] = useState<string>('');
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === 'night' ? 'day' : 'night'));
  };

  async function syncWorkspace(activeToken?: string | null) {
    setLoadingData(true);
    try {
      const health = await checkHealth();
      setBackendOnline(true);
      if (health.ml_model_version) {
        setModelVersion(health.ml_model_version);
      }

      const effectiveToken = activeToken ?? token;
      if (!effectiveToken) {
        setBanner({
          kind: 'warn',
          text: 'Backend is reachable. Sign in with admin@aegissentinel.local to load live persisted alerts, incidents, and exports.',
        });
        setLoadingData(false);
        return;
      }

      const [liveAlerts, liveIncidents, liveMl, liveOverview] = await Promise.all([
        fetchAlerts().catch(() => null),
        fetchIncidents().catch(() => null),
        fetchMlMetrics().catch(() => null),
        fetchOverview().catch(() => null),
      ]);

      if (liveAlerts) {
        setAlerts(liveAlerts);
        if (liveAlerts.length > 0 && !liveAlerts.some((a) => a.id === selectedAlertId)) {
          setSelectedAlertId(liveAlerts[0].id);
        }
      }
      if (liveIncidents) {
        setIncidents(liveIncidents);
      }
      if (liveMl) {
        setMlMetrics(liveMl);
      }
      if (liveOverview) {
        setOverview(liveOverview);
      }
      setBanner({
        kind: 'ok',
        text: 'Connected to live FastAPI backend (127.0.0.1:8000).',
      });
    } catch {
      setBackendOnline(false);
      setBanner({
        kind: 'warn',
        text: 'Backend offline (127.0.0.1:8000 not responding). Showing local sample telemetry so you can inspect the UI and theme toggle.',
      });
    } finally {
      setLoadingData(false);
    }
  }

  useEffect(() => {
    void syncWorkspace(token);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthBusy(true);
    try {
      const res = await login(email, password);
      setToken(res.access_token);
      await syncWorkspace(res.access_token);
    } catch (err) {
      setBanner({
        kind: 'warn',
        text: err instanceof Error ? err.message : 'Login failed.',
      });
    } finally {
      setAuthBusy(false);
    }
  }

  function handleLogout() {
    setStoredToken(null);
    setToken(null);
    setBanner({ kind: 'warn', text: 'Signed out of live session.' });
  }

  const filteredAlerts = useMemo(() => {
    return [...alerts]
      .filter((a) => {
        if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
        if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
        if (searchQuery.trim()) {
          const q = searchQuery.toLowerCase();
          const hay = `${a.alert_code} ${a.title} ${a.threat_category} ${a.src_ip} ${a.dst_ip} ${a.mitre_technique || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  }, [alerts, severityFilter, statusFilter, searchQuery]);

  const selectedAlert = useMemo(
    () => alerts.find((a) => a.id === selectedAlertId) ?? filteredAlerts[0] ?? null,
    [alerts, filteredAlerts, selectedAlertId]
  );

  async function handleAlertStatusChange(alertId: string, nextStatus: string) {
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, status: nextStatus } : a)));
    if (backendOnline && token) {
      try {
        const updated = await updateAlertStatus(alertId, nextStatus);
        setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, ...updated } : a)));
        setBanner({ kind: 'ok', text: `Alert updated to "${nextStatus}".` });
      } catch (err) {
        setBanner({
          kind: 'warn',
          text: err instanceof Error ? err.message : 'Could not persist alert status.',
        });
      }
    }
  }

  async function handleEscalateToIncident(alert: AlertItem) {
    const title = `${alert.alert_code}: ${alert.title}`;
    const summary = `Escalated from alert ${alert.alert_code} (${alert.src_ip} -> ${alert.dst_ip}, confidence ${Math.round(alert.confidence_score * 100)}%).`;
    if (backendOnline && token) {
      try {
        const created = await createIncident(title, alert.severity, summary);
        setIncidents((prev) => [created, ...prev]);
        setTab('incidents');
        setBanner({ kind: 'ok', text: `Created incident from ${alert.alert_code}.` });
        return;
      } catch (err) {
        setBanner({
          kind: 'warn',
          text: err instanceof Error ? err.message : 'Failed to create incident on backend.',
        });
      }
    }
    const localInc: IncidentItem = {
      id: `inc-${Date.now()}`,
      title,
      severity: alert.severity,
      status: 'open',
      created_at: new Date().toISOString(),
      summary,
      notes: [],
    };
    setIncidents((prev) => [localInc, ...prev]);
    setTab('incidents');
  }

  async function handleIngestSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!backendOnline || !token) {
      setIngestResult('Sign in with live backend running to score real telemetry.');
      return;
    }
    try {
      const res = await ingestTelemetry(telemetryForm);
      setIngestResult(JSON.stringify(res, null, 2));
      const refreshed = await fetchAlerts();
      setAlerts(refreshed);
      setBanner({
        kind: 'ok',
        text: `Ingested flow ${res.connection_id.slice(0, 8)} — suspicious: ${String(res.is_suspicious)} (${res.alerts_generated.length} alerts).`,
      });
    } catch (err) {
      setIngestResult(err instanceof Error ? err.message : 'Telemetry ingest failed');
    }
  }

  async function handlePcapSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!pcapFile) return;
    if (!backendOnline || !token) {
      setPcapResult('Sign in with live backend running to upload PCAP files.');
      return;
    }
    try {
      const res = await uploadPcap(pcapFile);
      setPcapResult(JSON.stringify(res, null, 2));
      const refreshed = await fetchAlerts();
      setAlerts(refreshed);
    } catch (err) {
      setPcapResult(err instanceof Error ? err.message : 'PCAP upload failed');
    }
  }

  async function handleCreateIncident(e: React.FormEvent) {
    e.preventDefault();
    if (!newIncTitle.trim()) return;
    if (backendOnline && token) {
      try {
        const created = await createIncident(newIncTitle.trim(), newIncSeverity, newIncSummary.trim());
        setIncidents((prev) => [created, ...prev]);
        setNewIncTitle('');
        setNewIncSummary('');
        setBanner({ kind: 'ok', text: 'Incident created.' });
        return;
      } catch (err) {
        setBanner({ kind: 'warn', text: err instanceof Error ? err.message : 'Create failed' });
      }
    }
    setIncidents((prev) => [
      {
        id: `inc-${Date.now()}`,
        title: newIncTitle.trim(),
        severity: newIncSeverity,
        status: 'open',
        created_at: new Date().toISOString(),
        summary: newIncSummary.trim(),
        notes: [],
      },
      ...prev,
    ]);
    setNewIncTitle('');
    setNewIncSummary('');
  }

  async function handleAddNote(incidentId: string) {
    const draft = (noteDrafts[incidentId] || '').trim();
    if (!draft) return;
    if (backendOnline && token) {
      try {
        const updated = await addIncidentNote(incidentId, draft);
        setIncidents((prev) => prev.map((inc) => (inc.id === incidentId ? { ...inc, ...updated } : inc)));
        setNoteDrafts((prev) => ({ ...prev, [incidentId]: '' }));
        return;
      } catch (err) {
        setBanner({ kind: 'warn', text: err instanceof Error ? err.message : 'Note failed' });
      }
    }
    setIncidents((prev) =>
      prev.map((inc) =>
        inc.id === incidentId
          ? {
              ...inc,
              notes: [...(inc.notes || []), { author: email, body: draft, created_at: new Date().toISOString() }],
            }
          : inc
      )
    );
    setNoteDrafts((prev) => ({ ...prev, [incidentId]: '' }));
  }

  async function handleExport(format: 'csv' | 'json') {
    try {
      const content = await downloadReport(format);
      const blob = new Blob([content], {
        type: format === 'csv' ? 'text/csv;charset=utf-8;' : 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegissentinel-report.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      setBanner({ kind: 'ok', text: `Exported ${format.toUpperCase()} report.` });
    } catch (err) {
      setBanner({
        kind: 'warn',
        text: err instanceof Error ? err.message : `Could not export ${format.toUpperCase()} report.`,
      });
    }
  }

  const openAlertsCount = alerts.filter((a) => a.status === 'open' || a.status === 'investigating').length;
  const criticalCount = alerts.filter((a) => a.severity === 'Critical').length;

  const featureChartData = useMemo(() => {
    const entries = Object.entries(mlMetrics.top_features || {});
    return entries.map(([name, importance]) => ({
      name,
      importance: Number((importance * 100).toFixed(2)),
    }));
  }, [mlMetrics.top_features]);

  const severityChartData = useMemo(() => {
    const counts: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const a of alerts) {
      counts[a.severity] = (counts[a.severity] || 0) + 1;
    }
    return Object.entries(counts).map(([severity, count]) => ({ severity, count }));
  }, [alerts]);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-mark">
            <Shield size={15} />
          </div>
          <span className="brand-title">AegisSentinel</span>
          <span className="brand-tag mono">ML {modelVersion}</span>
        </div>

        <nav className="nav-tabs" aria-label="Primary Workspace">
          <button
            type="button"
            className={`nav-tab ${tab === 'triage' ? 'active' : ''}`}
            onClick={() => setTab('triage')}
          >
            <AlertTriangle size={14} />
            Alert Triage
          </button>
          <button
            type="button"
            className={`nav-tab ${tab === 'telemetry' ? 'active' : ''}`}
            onClick={() => setTab('telemetry')}
          >
            <Activity size={14} />
            Telemetry & PCAP
          </button>
          <button
            type="button"
            className={`nav-tab ${tab === 'incidents' ? 'active' : ''}`}
            onClick={() => setTab('incidents')}
          >
            <Terminal size={14} />
            Incidents ({incidents.length})
          </button>
          <button
            type="button"
            className={`nav-tab ${tab === 'ml' ? 'active' : ''}`}
            onClick={() => setTab('ml')}
          >
            <Cpu size={14} />
            Model & Reports
          </button>
        </nav>

        <div className="topbar-actions">
          <span className="status-pill" title="Backend API status">
            <span className={`status-dot ${backendOnline ? '' : 'offline'}`} />
            {backendOnline ? 'API Online' : 'Sample Mode'}
          </span>

          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void syncWorkspace()}
            disabled={loadingData}
            title="Refresh data from backend"
          >
            <RefreshCw size={13} />
            Refresh
          </button>

          <button
            type="button"
            className="btn btn-sm"
            onClick={toggleTheme}
            aria-label={theme === 'night' ? 'Switch to Day mode' : 'Switch to Night mode'}
            title={theme === 'night' ? 'Switch to Day mode' : 'Switch to Night mode'}
          >
            {theme === 'night' ? <Sun size={13} /> : <Moon size={13} />}
            {theme === 'night' ? 'Day Mode' : 'Night Mode'}
          </button>
        </div>
      </header>

      <main className="workspace">
        {banner && (
          <div className={`banner ${banner.kind}`}>
            <span>{banner.text}</span>
            <button type="button" className="btn btn-sm" onClick={() => setBanner(null)}>
              Dismiss
            </button>
          </div>
        )}

        {/* Compact Auth Strip */}
        <section className="panel" style={{ marginBottom: 14 }}>
          <div className="panel-body" style={{ padding: '9px 14px' }}>
            {token ? (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
                  <CheckCircle2 size={14} style={{ color: 'var(--ok-fg)' }} />
                  <span>Authenticated operator:</span>
                  <strong className="mono">{email}</strong>
                </div>
                <button type="button" className="btn btn-sm" onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
            ) : (
              <form
                onSubmit={(e) => void handleLogin(e)}
                style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-secondary)' }}>
                  <KeyRound size={13} />
                  Operator Auth:
                </span>
                <input
                  className="input mono"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@aegissentinel.local"
                  style={{ width: 220 }}
                />
                <input
                  className="input mono"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password"
                  style={{ width: 185 }}
                />
                <button type="submit" className="btn btn-primary btn-sm" disabled={authBusy}>
                  {authBusy ? 'Signing in...' : 'Sign In to API'}
                </button>
              </form>
            )}
          </div>
        </section>

        {/* KPI Strip */}
        <section className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">
              <span>Active / Open Alerts</span>
              <AlertTriangle size={14} style={{ color: 'var(--sev-high-fg)' }} />
            </div>
            <div className="kpi-value mono tabular">{openAlertsCount}</div>
            <div className="kpi-sub tabular">{alerts.length} total alerts in queue</div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">
              <span>Critical Severity</span>
              <Shield size={14} style={{ color: 'var(--sev-crit-fg)' }} />
            </div>
            <div className="kpi-value mono tabular">{criticalCount}</div>
            <div className="kpi-sub">Immediate triage recommended</div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">
              <span>Model ROC-AUC</span>
              <Cpu size={14} style={{ color: 'var(--accent)' }} />
            </div>
            <div className="kpi-value mono tabular">
              {mlMetrics.roc_auc !== undefined ? mlMetrics.roc_auc.toFixed(4) : '1.0000'}
            </div>
            <div className="kpi-sub mono tabular">
              {mlMetrics.avg_inference_latency_ms ?? 0.0749} ms / flow
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-label">
              <span>Throughput</span>
              <Activity size={14} style={{ color: 'var(--ok-fg)' }} />
            </div>
            <div className="kpi-value mono tabular">
              {(mlMetrics.throughput_flows_per_sec ?? 13351).toLocaleString()}
            </div>
            <div className="kpi-sub">flows/sec baseline</div>
          </div>
        </section>

        {tab === 'triage' && (
          <>
            <div className="split-grid">
              <section className="panel">
                <div className="toolbar">
                  <div style={{ position: 'relative', flex: '1 1 200px' }}>
                    <Search
                      size={13}
                      style={{
                        position: 'absolute',
                        left: 9,
                        top: '50%',
                        transform: 'translateY(-50%)',
                        color: 'var(--text-muted)',
                      }}
                    />
                    <input
                      className="input"
                      style={{ width: '100%', paddingLeft: 28 }}
                      placeholder="Filter IP, alert code, MITRE ID, title..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                    />
                  </div>

                  <select
                    className="select"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    aria-label="Filter by severity"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>

                  <select
                    className="select"
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    aria-label="Filter by status"
                  >
                    <option value="ALL">All Statuses</option>
                    <option value="open">Open</option>
                    <option value="acknowledged">Acknowledged</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>

                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Code</th>
                        <th>Severity</th>
                        <th>Alert</th>
                        <th>Source → Dest</th>
                        <th>Conf.</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAlerts.length === 0 ? (
                        <tr>
                          <td colSpan={6}>
                            <div className="empty-state">No alerts match the current filter.</div>
                          </td>
                        </tr>
                      ) : (
                        filteredAlerts.map((alert) => (
                          <tr
                            key={alert.id}
                            className={selectedAlert?.id === alert.id ? 'selected' : ''}
                            onClick={() => setSelectedAlertId(alert.id)}
                          >
                            <td className="mono">{alert.alert_code}</td>
                            <td>
                              <span className={`badge sev-${alert.severity}`}>{alert.severity}</span>
                            </td>
                            <td>
                              <div style={{ fontWeight: 500 }}>{alert.title}</div>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                {alert.threat_category}
                                {alert.mitre_technique ? ` • ${alert.mitre_technique}` : ''}
                              </div>
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {alert.src_ip} → {alert.dst_ip}
                              {alert.dst_port ? `:${alert.dst_port}` : ''}
                            </td>
                            <td className="mono tabular">{Math.round(alert.confidence_score * 100)}%</td>
                            <td>
                              <span className="status-tag">{alert.status}</span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* Alert Inspector */}
              <section className="panel">
                <div className="panel-header">
                  <span className="panel-title">Alert Inspector</span>
                  {selectedAlert && <span className="mono" style={{ fontSize: 11.5 }}>{selectedAlert.alert_code}</span>}
                </div>
                <div className="panel-body">
                  {!selectedAlert ? (
                    <div className="empty-state">Select an alert row to inspect evidence and actions.</div>
                  ) : (
                    <>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span className={`badge sev-${selectedAlert.severity}`}>{selectedAlert.severity}</span>
                        <span className="status-tag">{selectedAlert.status}</span>
                        {selectedAlert.mitre_tactic && (
                          <span className="status-tag mono">
                            {selectedAlert.mitre_tactic} ({selectedAlert.mitre_technique})
                          </span>
                        )}
                      </div>

                      <h3 style={{ margin: '10px 0 4px', fontSize: 14.5, fontWeight: 600 }}>
                        {selectedAlert.title}
                      </h3>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                        {selectedAlert.threat_category}
                      </div>

                      <div className="kv-list">
                        <div className="kv-item">
                          <div className="k">Source IP</div>
                          <div className="v mono">{selectedAlert.src_ip}</div>
                        </div>
                        <div className="kv-item">
                          <div className="k">Destination IP</div>
                          <div className="v mono">
                            {selectedAlert.dst_ip}
                            {selectedAlert.dst_port ? `:${selectedAlert.dst_port}` : ''}
                          </div>
                        </div>
                        <div className="kv-item">
                          <div className="k">Detection Method</div>
                          <div className="v mono">{selectedAlert.detection_method || 'ml_detector'}</div>
                        </div>
                        <div className="kv-item">
                          <div className="k">Confidence</div>
                          <div className="v mono tabular">{(selectedAlert.confidence_score * 100).toFixed(1)}%</div>
                        </div>
                      </div>

                      <div style={{ marginBottom: 12 }}>
                        <div style={{ fontSize: 11.5, fontWeight: 600, marginBottom: 6 }}>Triage Action</div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                          {(['acknowledged', 'investigating', 'resolved', 'false_positive'] as const).map((st) => (
                            <button
                              key={st}
                              type="button"
                              className={`btn btn-sm ${selectedAlert.status === st ? 'btn-primary' : ''}`}
                              onClick={() => void handleAlertStatusChange(selectedAlert.id, st)}
                            >
                              {st.replace('_', ' ')}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div style={{ marginBottom: 12 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => void handleEscalateToIncident(selectedAlert)}
                        >
                          Escalate to Incident
                        </button>
                      </div>

                      {selectedAlert.recommended_steps && selectedAlert.recommended_steps.length > 0 && (
                        <div style={{ marginBottom: 12 }}>
                          <div style={{ fontSize: 11.5, fontWeight: 600 }}>Recommended Steps</div>
                          <ol className="step-list">
                            {selectedAlert.recommended_steps.map((step, idx) => (
                              <li key={idx}>{step}</li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {selectedAlert.evidence && (
                        <div>
                          <div style={{ fontSize: 11.5, fontWeight: 600, marginBottom: 6 }}>Evidence Payload</div>
                          <pre className="pre-box">{JSON.stringify(selectedAlert.evidence, null, 2)}</pre>
                        </div>
                      )}
                    </>
                  )}
                </div>
              </section>
            </div>

            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Severity Distribution</span>
              </div>
              <div className="panel-body" style={{ height: 190 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                    <XAxis dataKey="severity" stroke="var(--text-muted)" fontSize={12} />
                    <YAxis allowDecimals={false} stroke="var(--text-muted)" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        background: 'var(--bg-surface)',
                        border: '1px solid var(--border-strong)',
                        color: 'var(--text-primary)',
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" fill="var(--accent)" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>
          </>
        )}

        {tab === 'telemetry' && (
          <div className="split-grid">
            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Ingest Flow Telemetry (/api/v1/telemetry/ingest)</span>
              </div>
              <div className="panel-body">
                <form onSubmit={(e) => void handleIngestSubmit(e)}>
                  <div className="form-grid">
                    <div className="field">
                      <label>Source IP</label>
                      <input
                        className="input mono"
                        value={telemetryForm.src_ip}
                        onChange={(e) => setTelemetryForm({ ...telemetryForm, src_ip: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label>Destination IP</label>
                      <input
                        className="input mono"
                        value={telemetryForm.dst_ip}
                        onChange={(e) => setTelemetryForm({ ...telemetryForm, dst_ip: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label>Destination Port</label>
                      <input
                        className="input mono"
                        type="number"
                        value={telemetryForm.dst_port}
                        onChange={(e) => setTelemetryForm({ ...telemetryForm, dst_port: Number(e.target.value) })}
                      />
                    </div>
                    <div className="field">
                      <label>Fwd Packets</label>
                      <input
                        className="input mono"
                        type="number"
                        value={telemetryForm.fwd_packets}
                        onChange={(e) => setTelemetryForm({ ...telemetryForm, fwd_packets: Number(e.target.value) })}
                      />
                    </div>
                    <div className="field">
                      <label>Fwd Bytes</label>
                      <input
                        className="input mono"
                        type="number"
                        value={telemetryForm.fwd_bytes}
                        onChange={(e) => setTelemetryForm({ ...telemetryForm, fwd_bytes: Number(e.target.value) })}
                      />
                    </div>
                    <div className="field">
                      <label>Duration (sec)</label>
                      <input
                        className="input mono"
                        type="number"
                        step="0.01"
                        value={telemetryForm.duration_sec}
                        onChange={(e) => setTelemetryForm({ ...telemetryForm, duration_sec: Number(e.target.value) })}
                      />
                    </div>
                  </div>
                  <div style={{ marginTop: 12 }}>
                    <button type="submit" className="btn btn-primary">
                      <Send size={13} />
                      Score & Ingest Flow
                    </button>
                  </div>
                </form>
                {ingestResult && (
                  <div style={{ marginTop: 12 }}>
                    <pre className="pre-box">{ingestResult}</pre>
                  </div>
                )}
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Upload PCAP Capture (/api/v1/telemetry/upload-pcap)</span>
              </div>
              <div className="panel-body">
                <form onSubmit={(e) => void handlePcapSubmit(e)}>
                  <div className="field">
                    <label>PCAP / PCAPNG File</label>
                    <input
                      className="input"
                      type="file"
                      accept=".pcap,.pcapng,.cap"
                      onChange={(e) => setPcapFile(e.target.files?.[0] ?? null)}
                    />
                  </div>
                  <div style={{ marginTop: 12 }}>
                    <button type="submit" className="btn" disabled={!pcapFile}>
                      <FileUp size={13} />
                      Analyze PCAP
                    </button>
                  </div>
                </form>
                {pcapResult && (
                  <div style={{ marginTop: 12 }}>
                    <pre className="pre-box">{pcapResult}</pre>
                  </div>
                )}
              </div>
            </section>
          </div>
        )}

        {tab === 'incidents' && (
          <div className="split-grid">
            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Incident Cases</span>
              </div>
              <div className="panel-body">
                {incidents.length === 0 ? (
                  <div className="empty-state">No incidents recorded yet.</div>
                ) : (
                  incidents.map((inc) => (
                    <div
                      key={inc.id}
                      style={{
                        border: '1px solid var(--border-subtle)',
                        borderRadius: 'var(--radius-md)',
                        padding: 12,
                        marginBottom: 10,
                        background: 'var(--bg-surface-elevated)',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                        <strong style={{ fontSize: 13.5 }}>{inc.title}</strong>
                        <span className={`badge sev-${inc.severity}`}>{inc.severity}</span>
                      </div>
                      {inc.summary && (
                        <p style={{ margin: '6px 0 8px', color: 'var(--text-secondary)', fontSize: 12.5 }}>
                          {inc.summary}
                        </p>
                      )}
                      {inc.notes && inc.notes.length > 0 && (
                        <div style={{ marginBottom: 8 }}>
                          {inc.notes.map((n, idx) => (
                            <div
                              key={n.id || idx}
                              style={{
                                fontSize: 12,
                                padding: '6px 8px',
                                marginTop: 4,
                                borderRadius: 'var(--radius-sm)',
                                background: 'var(--bg-input)',
                                border: '1px solid var(--border-subtle)',
                              }}
                            >
                              <span className="mono" style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                                {n.author || 'analyst'}:{' '}
                              </span>
                              <span>{n.body}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      <div style={{ display: 'flex', gap: 6 }}>
                        <input
                          className="input"
                          style={{ flex: 1 }}
                          placeholder="Add investigation note..."
                          value={noteDrafts[inc.id] || ''}
                          onChange={(e) => setNoteDrafts({ ...noteDrafts, [inc.id]: e.target.value })}
                        />
                        <button type="button" className="btn btn-sm" onClick={() => void handleAddNote(inc.id)}>
                          Add Note
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Open New Incident</span>
              </div>
              <div className="panel-body">
                <form onSubmit={(e) => void handleCreateIncident(e)}>
                  <div className="field" style={{ marginBottom: 10 }}>
                    <label>Title</label>
                    <input
                      className="input"
                      value={newIncTitle}
                      onChange={(e) => setNewIncTitle(e.target.value)}
                      placeholder="e.g., Suspicious C2 callback from workstation"
                    />
                  </div>
                  <div className="field" style={{ marginBottom: 10 }}>
                    <label>Severity</label>
                    <select
                      className="select"
                      value={newIncSeverity}
                      onChange={(e) => setNewIncSeverity(e.target.value)}
                    >
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                      <option value="Low">Low</option>
                    </select>
                  </div>
                  <div className="field" style={{ marginBottom: 12 }}>
                    <label>Summary</label>
                    <textarea
                      className="textarea"
                      value={newIncSummary}
                      onChange={(e) => setNewIncSummary(e.target.value)}
                      placeholder="Initial scope, affected hosts, observed indicators..."
                    />
                  </div>
                  <button type="submit" className="btn btn-primary">
                    Create Incident
                  </button>
                </form>
              </div>
            </section>
          </div>
        )}

        {tab === 'ml' && (
          <div className="split-grid">
            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Top Feature Importances (%)</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button type="button" className="btn btn-sm" onClick={() => void handleExport('csv')}>
                    <Download size={12} />
                    Export CSV
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void handleExport('json')}>
                    <Download size={12} />
                    Export JSON
                  </button>
                </div>
              </div>
              <div className="panel-body" style={{ height: 260 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={featureChartData} layout="vertical" margin={{ left: 24 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                    <XAxis type="number" stroke="var(--text-muted)" fontSize={12} />
                    <YAxis type="category" dataKey="name" stroke="var(--text-muted)" fontSize={11.5} width={115} />
                    <Tooltip
                      contentStyle={{
                        background: 'var(--bg-surface)',
                        border: '1px solid var(--border-strong)',
                        color: 'var(--text-primary)',
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="importance" fill="var(--accent)" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">Model & Overview Payload</span>
              </div>
              <div className="panel-body">
                <pre className="pre-box">
                  {JSON.stringify(overview ? { mlMetrics, overview } : mlMetrics, null, 2)}
                </pre>
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
