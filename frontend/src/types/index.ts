// Shared TypeScript types mirroring the Go backend models.
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type AlertStatus = 'OPEN' | 'RESOLVED' | 'MUTED';
export type EventType = 'PROCESS' | 'NETWORK' | 'FILE' | 'DOCKER';

export interface User {
  id: string;
  username: string;
  role: string;
  created_at: string;
}

export interface Container {
  id: string;
  name: string;
  image: string;
  status: string;
  created_at: string;
  labels?: Record<string, string>;
}

export interface Process {
  container_id: string;
  pid: number;
  ppid: number;
  comm: string;
  cmdline: string;
  username: string;
  created_at: string;
}

export interface Event {
  id: string;
  container_id: string;
  event_type: EventType;
  payload: unknown;
  created_at: string;
}

export interface Alert {
  id: string;
  rule_id: string;
  container_id: string;
  event_id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  created_at: string;
}

export interface Stats {
  events_total: number;
  alerts_total: number;
  ws_clients: number;
  rules_registered: number;
  version?: string;
}

export interface Health {
  status: string;
  db: string;
  redis: string;
  version: string;
  time: string;
}

// WebSocket message from server
export interface WSMessage<T = unknown> {
  type: string;
  topic: string;
  timestamp: string;
  data: T;
}
