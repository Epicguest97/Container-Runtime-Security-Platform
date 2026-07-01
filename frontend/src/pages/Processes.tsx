import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Cpu, RefreshCw, Search } from 'lucide-react';
import { containersApi } from '../api/client';
import { shortID, relativeTime } from '../utils/format';
import type { Container, Process } from '../types';

const Processes: React.FC = () => {
  const [selectedContainer, setSelectedContainer] = useState<string>('');
  const [search, setSearch] = useState('');

  const { data: containers = [] } = useQuery<Container[]>({
    queryKey: ['containers'],
    queryFn: () => containersApi.list(),
  });

  const runningContainers = (containers as Container[]).filter(c => c.status === 'running');

  const { data: processes = [], isLoading, refetch } = useQuery<Process[]>({
    queryKey: ['processes', selectedContainer],
    queryFn: () => selectedContainer
      ? containersApi.processes(selectedContainer)
      : Promise.resolve([]),
    enabled: !!selectedContainer,
    refetchInterval: 10000,
  });

  const filtered = (processes as Process[]).filter(p =>
    !search ||
    p.comm.toLowerCase().includes(search.toLowerCase()) ||
    p.cmdline.toLowerCase().includes(search.toLowerCase()) ||
    String(p.pid).includes(search)
  );

  return (
    <div className="fade-in">
      <div className="page-header">
        <div>
          <h1 className="page-title">Process Monitor</h1>
          <p className="page-subtitle">Real-time process tree by container</p>
        </div>
        <button className="btn btn-ghost" onClick={() => refetch()}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div className="filters-bar">
        <select className="select" style={{ minWidth: 220 }}
          value={selectedContainer} onChange={e => setSelectedContainer(e.target.value)}>
          <option value="">— Select a container —</option>
          {runningContainers.map((c: Container) => (
            <option key={c.id} value={c.id}>{c.name} ({shortID(c.id)})</option>
          ))}
        </select>
        {selectedContainer && (
          <div style={{ position: 'relative' }}>
            <Search size={13} style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input className="input" style={{ paddingLeft: 28, width: 200 }}
              placeholder="Filter processes…" value={search}
              onChange={e => setSearch(e.target.value)} />
          </div>
        )}
      </div>

      {!selectedContainer ? (
        <div className="empty-state" style={{ paddingTop: 60 }}>
          <Cpu size={40} />
          <h3>Select a container</h3>
          <p>Choose a running container above to see its process tree.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>PID</th>
                <th>PPID</th>
                <th>Name</th>
                <th>Command Line</th>
                <th>User</th>
                <th>Seen</th>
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
                      <Cpu size={28} />
                      <h3>No processes found</h3>
                      <p>The agent hasn't captured processes for this container yet.</p>
                    </div>
                  </td>
                </tr>
              )}
              {filtered.map((p: Process, i: number) => (
                <tr key={`${p.pid}-${i}`}>
                  <td><span className="td-mono" style={{ color: 'var(--accent-cyan)' }}>{p.pid}</span></td>
                  <td><span className="td-mono" style={{ color: 'var(--text-muted)' }}>{p.ppid}</span></td>
                  <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{p.comm}</td>
                  <td>
                    <span style={{
                      fontFamily: 'var(--font-mono)', fontSize: '0.72rem',
                      color: 'var(--text-secondary)', display: 'block',
                      maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap'
                    }}>{p.cmdline || '—'}</span>
                  </td>
                  <td>
                    <span style={{
                      padding: '1px 6px', borderRadius: 4, fontSize: '0.68rem', fontWeight: 600,
                      background: p.username === 'root' ? 'rgba(255,77,106,0.12)' : 'rgba(79,158,255,0.12)',
                      color: p.username === 'root' ? 'var(--sev-critical)' : 'var(--accent-blue)',
                      border: `1px solid ${p.username === 'root' ? 'rgba(255,77,106,0.25)' : 'rgba(79,158,255,0.25)'}`
                    }}>{p.username || 'root'}</span>
                  </td>
                  <td style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                    {relativeTime(p.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default Processes;
