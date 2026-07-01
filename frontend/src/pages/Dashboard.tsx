import React, { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend, AreaChart, Area
} from 'recharts';
import { ShieldAlert, Activity, Box, Cpu, BookOpen, Users } from 'lucide-react';
import { statsApi, alertsApi, containersApi } from '../api/client';
import { useWS } from '../contexts/WSContext';
import { severityClass, relativeTime, shortID } from '../utils/format';
import type { Alert, Severity } from '../types';

const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: '#ff4d6a', HIGH: '#ff9500', MEDIUM: '#ffd700', LOW: '#00e676',
};

const StatCard: React.FC<{
  label: string; value: number | string; sub?: string;
  color: string; icon: React.ReactNode;
}> = ({ label, value, sub, color, icon }) => (
  <div className={`stat-card ${color}`}>
    <div className="stat-label">
      {icon}
      {label}
    </div>
    <div className="stat-value">{value}</div>
    {sub && <div className="stat-sub">{sub}</div>}
  </div>
);

const Dashboard: React.FC = () => {
  const { liveAlerts, liveEvents, status } = useWS();

  const { data: stats } = useQuery({
    queryKey: ['stats'],
    queryFn: statsApi.get,
    refetchInterval: 5000,
  });

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: statsApi.health,
    refetchInterval: 10000,
  });

  const { data: recentAlerts } = useQuery({
    queryKey: ['alerts', 'recent'],
    queryFn: () => alertsApi.list({ limit: 20 }),
    refetchInterval: 15000,
  });

  const { data: containers } = useQuery({
    queryKey: ['containers'],
    queryFn: () => containersApi.list(),
    refetchInterval: 15000,
  });

  // Severity distribution for pie chart
  const sevDistribution = useMemo(() => {
    const alerts: Alert[] = recentAlerts ?? [];
    const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    alerts.forEach(a => { counts[a.severity] = (counts[a.severity] ?? 0) + 1; });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [recentAlerts]);

  // Live event type distribution
  const eventTypeData = useMemo(() => {
    const counts: Record<string, number> = {};
    liveEvents.forEach(e => { counts[e.event_type] = (counts[e.event_type] ?? 0) + 1; });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [liveEvents]);

  // Synthetic timeline from live events
  const timeline = useMemo(() => {
    const byMinute: Record<string, number> = {};
    liveEvents.slice(0, 30).forEach(e => {
      const m = new Date(e.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      byMinute[m] = (byMinute[m] ?? 0) + 1;
    });
    return Object.entries(byMinute).slice(-10).map(([t, v]) => ({ t, v }));
  }, [liveEvents]);

  const runningContainers = (containers ?? []).filter((c: any) => c.status === 'running').length;
  const criticalAlerts = (recentAlerts ?? []).filter((a: Alert) => a.severity === 'CRITICAL').length;

  return (
    <div className="fade-in">
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Dashboard</h1>
          <p className="page-subtitle">Real-time container runtime monitoring</p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
            DB: <span style={{ color: health?.db === 'ok' ? 'var(--accent-green)' : 'var(--sev-critical)' }}>{health?.db ?? '…'}</span>
            {' · '}
            Redis: <span style={{ color: health?.redis === 'ok' ? 'var(--accent-green)' : 'var(--sev-critical)' }}>{health?.redis ?? '…'}</span>
            {' · '}
            v{health?.version ?? '…'}
          </span>
          {status === 'connected'
            ? <span className="live-dot" style={{ fontSize: '0.72rem' }}>LIVE</span>
            : <span style={{ fontSize: '0.72rem', color: 'var(--sev-critical)' }}>● OFFLINE</span>
          }
        </div>
      </div>

      {/* ── Stat Cards ── */}
      <div className="stat-grid">
        <StatCard label="Total Events" value={stats?.events_total ?? 0}
          sub="all time" color="blue" icon={<Activity size={12} />} />
        <StatCard label="Total Alerts" value={stats?.alerts_total ?? 0}
          sub={`${criticalAlerts} critical`} color="red" icon={<ShieldAlert size={12} />} />
        <StatCard label="Live Containers" value={runningContainers}
          sub={`${(containers ?? []).length} total`} color="green" icon={<Box size={12} />} />
        <StatCard label="Live Events (ws)" value={liveEvents.length}
          sub="streamed this session" color="purple" icon={<Cpu size={12} />} />
        <StatCard label="Rules Active" value={stats?.rules_registered ?? 0}
          sub="detection rules" color="orange" icon={<BookOpen size={12} />} />
        <StatCard label="WS Clients" value={stats?.ws_clients ?? 0}
          sub="connected dashboards" color="blue" icon={<Users size={12} />} />
      </div>

      {/* ── Charts + Feed ── */}
      <div className="section-grid wide" style={{ marginBottom: 16 }}>
        {/* Event Timeline */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Live Event Stream</span>
            <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
              {liveEvents.length} events this session
            </span>
          </div>
          {timeline.length === 0
            ? <div className="empty-state" style={{ padding: '24px' }}>
                <Activity size={28} />
                <p>Waiting for events…</p>
              </div>
            : <div className="chart-container">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timeline}>
                    <defs>
                      <linearGradient id="evGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#4f9eff" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="#4f9eff" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="t" tick={{ fill: '#4d6a99', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: '#4d6a99', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{ background: '#111d35', border: '1px solid rgba(99,179,237,0.2)', borderRadius: 8, fontSize: 12 }}
                      labelStyle={{ color: '#8ba3c7' }} itemStyle={{ color: '#4f9eff' }}
                    />
                    <Area type="monotone" dataKey="v" stroke="#4f9eff" fill="url(#evGrad)" strokeWidth={2} dot={false} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
          }
        </div>

        {/* Severity Pie */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Alert Severity</span>
          </div>
          {sevDistribution.every(d => d.value === 0)
            ? <div className="empty-state" style={{ padding: '24px' }}>
                <ShieldAlert size={28} />
                <p>No alerts detected</p>
              </div>
            : <div className="chart-container">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={sevDistribution} cx="50%" cy="45%" outerRadius={70}
                      dataKey="value" nameKey="name" strokeWidth={0}>
                      {sevDistribution.map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name as Severity] ?? '#4f9eff'} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{ background: '#111d35', border: '1px solid rgba(99,179,237,0.2)', borderRadius: 8, fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11, color: '#8ba3c7' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
          }
        </div>
      </div>

      {/* ── Bottom Row ── */}
      <div className="section-grid">
        {/* Live Alert Feed */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Live Alert Feed</span>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
              {liveAlerts.length} received
            </span>
          </div>
          <div className="alert-feed">
            {liveAlerts.length === 0
              ? <div className="empty-state" style={{ padding: '20px' }}>
                  <ShieldAlert size={24} />
                  <p>No alerts yet — monitoring is active</p>
                </div>
              : liveAlerts.map((a, i) => (
                  <div key={`${a.id}-${i}`} className={`alert-item ${a.severity?.toLowerCase()}`}>
                    <ShieldAlert size={14} style={{ color: SEVERITY_COLORS[a.severity], flexShrink: 0, marginTop: 1 }} />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="alert-rule">{a.title ?? a.rule_id}</div>
                      <div className="alert-meta">
                        {shortID(a.container_id)} · {relativeTime(a.created_at)}
                      </div>
                    </div>
                    <span className={severityClass(a.severity)}>{a.severity}</span>
                  </div>
                ))
            }
          </div>
        </div>

        {/* Event Type Bar */}
        <div className="card">
          <div className="card-header">
            <span className="card-title">Events by Type (Live)</span>
          </div>
          {eventTypeData.length === 0
            ? <div className="empty-state" style={{ padding: '24px' }}>
                <Activity size={24} />
                <p>No events streamed yet</p>
              </div>
            : <div className="chart-container">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={eventTypeData} barSize={28}>
                    <XAxis dataKey="name" tick={{ fill: '#4d6a99', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: '#4d6a99', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{ background: '#111d35', border: '1px solid rgba(99,179,237,0.2)', borderRadius: 8, fontSize: 12 }}
                      cursor={{ fill: 'rgba(79,158,255,0.06)' }}
                    />
                    <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                      {eventTypeData.map((e, i) => (
                        <Cell key={i} fill={['#4f9eff','#00d4ff','#9b59ff','#ffd700'][i % 4]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
          }
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
