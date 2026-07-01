import type { Severity, AlertStatus, EventType } from '../types';

export const severityClass = (sev: Severity) =>
  `badge badge-${sev.toLowerCase()}`;

export const statusClass = (s: AlertStatus) =>
  `badge badge-${s.toLowerCase()}`;

export const eventTypeClass = (t: EventType) =>
  `badge badge-${t.toLowerCase()}`;

export const containerStatusClass = (s: string) =>
  s === 'running' ? 'badge badge-running' : 'badge badge-stopped';

export function relativeTime(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const s = Math.floor(diff / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function shortID(id: string): string {
  return id.slice(0, 12);
}

export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString();
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1,
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: 'var(--sev-critical)',
  HIGH:     'var(--sev-high)',
  MEDIUM:   'var(--sev-medium)',
  LOW:      'var(--sev-low)',
};
