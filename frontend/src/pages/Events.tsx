import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, RefreshCw, Filter } from 'lucide-react';
import { eventsApi } from '../api/client';
import { eventTypeClass, shortID, relativeTime } from '../utils/format';
import { useWS } from '../contexts/WSContext';
import type { Event } from '../types';

const Events: React.FC = () => {
  const [typeFilter, setTypeFilter] = useState('');
  const { liveEvents } = useWS();

  const { data: events = [], isLoading, refetch } = useQuery<Event[]>({
    queryKey: ['events', typeFilter],
    queryFn: () => eventsApi.list({ limit: 100, ...(typeFilter && { event_type: typeFilter }) }),
    refetchInterval: 20000,
  });

  // Merge live events with DB events, deduplicate
  const combined = [
    ...liveEvents.filter(le => !events.find(e => e.id === le.id)),
    ...events,
  ].filter(e => !typeFilter || e.event_type === typeFilter).slice(0, 200);

  const getPayloadSummary = (evt: Event): string => {
    try {
      const p = evt.payload as any;
      if (p?.comm || p?.cmdline) return `${p.comm} — ${(p.cmdline ?? '').slice(0, 60)}`;
      if (p?.action)             return `Docker: ${p.action}`;
      if (p?.remote_addr)        return `${p.local_addr} → ${p.remote_addr}:${p.remote_port}`;
      if (p?.path)               return p.path;
      return JSON.stringify(p).slice(0, 80);
    } catch { return '—'; }
  };

  return (
    <div className="fade-in">
      <div className="page-header">
        <div>
          <h1 className="page-title">Event Log</h1>
          <p className="page-subtitle">{combined.length} events · streaming live</p>
        </div>
        <button className="btn btn-ghost" onClick={() => refetch()}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div className="filters-bar">
        <Filter size={13} style={{ color: 'var(--text-muted)' }} />
        <select className="select" value={typeFilter} onChange={e => setTypeFilter(e.target.value)}>
          <option value="">All Types</option>
          <option value="PROCESS">PROCESS</option>
          <option value="NETWORK">NETWORK</option>
          <option value="FILE">FILE</option>
          <option value="DOCKER">DOCKER</option>
        </select>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Event ID</th>
              <th>Type</th>
              <th>Container</th>
              <th>Details</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr className="loading-row">
                <td colSpan={5}><div className="spinner" style={{ margin: '0 auto' }} /></td>
              </tr>
            )}
            {!isLoading && combined.length === 0 && (
              <tr>
                <td colSpan={5}>
                  <div className="empty-state">
                    <Activity size={32} />
                    <h3>No events yet</h3>
                    <p>Events are collected automatically from all monitored containers.</p>
                  </div>
                </td>
              </tr>
            )}
            {combined.map((evt, i) => (
              <tr key={`${evt.id}-${i}`}>
                <td><span className="td-mono">{evt.id.slice(0, 18)}…</span></td>
                <td><span className={eventTypeClass(evt.event_type)}>{evt.event_type}</span></td>
                <td><span className="td-mono">{shortID(evt.container_id)}</span></td>
                <td>
                  <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                    {getPayloadSummary(evt)}
                  </span>
                </td>
                <td style={{ color: 'var(--text-muted)', fontSize: '0.78rem', whiteSpace: 'nowrap' }}>
                  {relativeTime(evt.created_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Events;
