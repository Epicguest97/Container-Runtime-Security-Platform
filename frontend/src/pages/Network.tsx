import React from 'react';
import { useWS } from '../contexts/WSContext';
import { eventTypeClass, shortID, relativeTime } from '../utils/format';
import { Network as NetworkIcon } from 'lucide-react';
import type { Event } from '../types';

const Network: React.FC = () => {
  const { liveEvents } = useWS();

  const networkEvents = liveEvents
    .filter(e => e.event_type === 'NETWORK') as Event[];

  return (
    <div className="fade-in">
      <div className="page-header">
        <div>
          <h1 className="page-title">Network Activity</h1>
          <p className="page-subtitle">Live outbound TCP connections from containers</p>
        </div>
        <span className="live-dot" style={{ fontSize: '0.72rem' }}>LIVE</span>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Container</th>
              <th>Local</th>
              <th>Remote Address</th>
              <th>Remote Port</th>
              <th>Protocol</th>
              <th>Direction</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            {networkEvents.length === 0 && (
              <tr>
                <td colSpan={7}>
                  <div className="empty-state">
                    <NetworkIcon size={32} />
                    <h3>No network events yet</h3>
                    <p>Network connections from containers will appear here in real-time via WebSocket.</p>
                  </div>
                </td>
              </tr>
            )}
            {networkEvents.map((evt, i) => {
              const p = evt.payload as any;
              return (
                <tr key={`${evt.id}-${i}`}>
                  <td><span className="td-mono">{shortID(evt.container_id)}</span></td>
                  <td><span className="td-mono" style={{ color: 'var(--text-muted)' }}>{p?.local_addr}:{p?.local_port}</span></td>
                  <td>
                    <span className="td-mono"
                      style={{ color: p?.remote_addr?.startsWith('10.') || p?.remote_addr?.startsWith('192.168.') ? 'var(--sev-high)' : 'var(--accent-cyan)' }}>
                      {p?.remote_addr}
                    </span>
                  </td>
                  <td>
                    <span style={{
                      fontFamily: 'var(--font-mono)', fontSize: '0.78rem',
                      color: [4444, 1337, 31337, 9999].includes(p?.remote_port) ? 'var(--sev-critical)' : 'var(--text-secondary)',
                      fontWeight: [4444, 1337, 31337, 9999].includes(p?.remote_port) ? 700 : 400,
                    }}>{p?.remote_port}</span>
                  </td>
                  <td><span className={eventTypeClass('NETWORK')}>{p?.protocol ?? 'TCP'}</span></td>
                  <td>
                    <span style={{ fontSize: '0.72rem', color: p?.direction === 'OUTBOUND' ? 'var(--accent-orange)' : 'var(--accent-blue)' }}>
                      {p?.direction ?? '—'}
                    </span>
                  </td>
                  <td style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>
                    {relativeTime(evt.created_at)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {networkEvents.length > 0 && (
        <div style={{ marginTop: 16, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Legend:</span>
          <span style={{ fontSize: '0.72rem', color: 'var(--sev-critical)' }}>● Known C2 port</span>
          <span style={{ fontSize: '0.72rem', color: 'var(--sev-high)' }}>● Private RFC-1918 (lateral movement)</span>
          <span style={{ fontSize: '0.72rem', color: 'var(--accent-cyan)' }}>● Public IP</span>
        </div>
      )}
    </div>
  );
};

export default Network;
