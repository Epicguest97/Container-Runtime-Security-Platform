import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Box, RefreshCw, Search } from 'lucide-react';
import { containersApi } from '../api/client';
import { containerStatusClass, shortID, relativeTime } from '../utils/format';
import type { Container } from '../types';

const Containers: React.FC = () => {
  const [search, setSearch] = useState('');

  const { data: containers = [], isLoading, refetch } = useQuery<Container[]>({
    queryKey: ['containers'],
    queryFn: () => containersApi.list(),
    refetchInterval: 15000,
  });

  const filtered = containers.filter(c =>
    c.name.toLowerCase().includes(search.toLowerCase()) ||
    c.image.toLowerCase().includes(search.toLowerCase()) ||
    c.id.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="fade-in">
      <div className="page-header">
        <div>
          <h1 className="page-title">Containers</h1>
          <p className="page-subtitle">{containers.length} containers monitored</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <div style={{ position: 'relative' }}>
            <Search size={14} style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input className="input" style={{ paddingLeft: 28, width: 220 }}
              placeholder="Search containers…" value={search}
              onChange={e => setSearch(e.target.value)} />
          </div>
          <button className="btn btn-ghost" onClick={() => refetch()}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Container ID</th>
              <th>Name</th>
              <th>Image</th>
              <th>Status</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr className="loading-row">
                <td colSpan={5}><div className="spinner" style={{ margin: '0 auto' }} /></td>
              </tr>
            )}
            {!isLoading && filtered.length === 0 && (
              <tr>
                <td colSpan={5}>
                  <div className="empty-state">
                    <Box size={32} />
                    <h3>No containers found</h3>
                    <p>Start Docker containers on the monitored host — they'll appear here automatically.</p>
                  </div>
                </td>
              </tr>
            )}
            {filtered.map(c => (
              <tr key={c.id}>
                <td><span className="td-mono">{shortID(c.id)}</span></td>
                <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{c.name}</td>
                <td><span className="pill">{c.image}</span></td>
                <td><span className={containerStatusClass(c.status)}>{c.status}</span></td>
                <td style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>
                  {c.created_at ? relativeTime(c.created_at) : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Containers;
