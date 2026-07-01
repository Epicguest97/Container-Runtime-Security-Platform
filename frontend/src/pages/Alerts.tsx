import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { ShieldAlert, RefreshCw, Filter, CheckCircle, VolumeX } from 'lucide-react';
import { alertsApi } from '../api/client';
import { severityClass, statusClass, shortID, relativeTime } from '../utils/format';
import { useWS } from '../contexts/WSContext';
import type { Alert, Severity } from '../types';

const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: '#ff4d6a', HIGH: '#ff9500', MEDIUM: '#ffd700', LOW: '#00e676',
};

const Alerts: React.FC = () => {
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const qc = useQueryClient();
  const { liveAlerts } = useWS();

  const { data: alerts = [], isLoading, refetch } = useQuery<Alert[]>({
    queryKey: ['alerts', severityFilter, statusFilter],
    queryFn: () => alertsApi.list({
      ...(severityFilter && { severity: severityFilter }),
      ...(statusFilter && { status: statusFilter }),
      limit: 100,
    }),
    refetchInterval: 15000,
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      alertsApi.updateStatus(id, status),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['alerts'] }),
  });

  const combined = [
    ...liveAlerts.filter(la => !alerts.find(a => a.id === la.id)),
    ...alerts,
  ].slice(0, 200);

  const filtered = combined.filter(a => {
    if (severityFilter && a.severity !== severityFilter) return false;
    if (statusFilter && a.status !== statusFilter) return false;
    return true;
  });

  return (
    <div className="fade-in">
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Alerts</h1>
          <p className="page-subtitle">{filtered.length} alerts · {liveAlerts.length} live from WebSocket</p>
        </div>
        <button className="btn btn-ghost" onClick={() => refetch()}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div className="filters-bar">
        <Filter size={13} style={{ color: 'var(--text-muted)' }} />
        <select className="select" value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}>
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select className="select" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
          <option value="">All Statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="MUTED">MUTED</option>
        </select>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Rule / Title</th>
              <th>Container</th>
              <th>Status</th>
              <th>Time</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr className="loading-row">
                <td colSpan={6}><div className="spinner" style={{ margin: '0 auto' }} /></td>
              </tr>
            )}
            {!isLoading && filtered.length === 0 && (
              <tr>
                <td colSpan={6}>
                  <div className="empty-state">
                    <ShieldAlert size={32} />
                    <h3>No alerts</h3>
                    <p>No security alerts match your filters. The system is monitoring {' '}
                      <span style={{ color: 'var(--accent-green)' }}>actively</span>.
                    </p>
                  </div>
                </td>
              </tr>
            )}
            {filtered.map((alert, i) => (
              <tr key={`${alert.id}-${i}`} style={{
                borderLeft: `3px solid ${SEVERITY_COLORS[alert.severity] ?? '#4d6a99'}`
              }}>
                <td><span className={severityClass(alert.severity)}>{alert.severity}</span></td>
                <td>
                  <div style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.82rem' }}>
                    {alert.title}
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: 2 }}>
                    {alert.rule_id}
                  </div>
                </td>
                <td><span className="td-mono">{shortID(alert.container_id)}</span></td>
                <td><span className={statusClass(alert.status ?? 'OPEN')}>{alert.status ?? 'OPEN'}</span></td>
                <td style={{ color: 'var(--text-muted)', fontSize: '0.78rem', whiteSpace: 'nowrap' }}>
                  {relativeTime(alert.created_at)}
                </td>
                <td>
                  <div style={{ display: 'flex', gap: 4 }}>
                    {alert.status !== 'RESOLVED' && (
                      <button className="btn btn-ghost btn-sm" title="Resolve"
                        onClick={() => updateMutation.mutate({ id: alert.id, status: 'RESOLVED' })}>
                        <CheckCircle size={12} style={{ color: 'var(--accent-green)' }} />
                      </button>
                    )}
                    {alert.status !== 'MUTED' && (
                      <button className="btn btn-ghost btn-sm" title="Mute"
                        onClick={() => updateMutation.mutate({ id: alert.id, status: 'MUTED' })}>
                        <VolumeX size={12} style={{ color: 'var(--text-muted)' }} />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Alerts;
