import React, { createContext, useContext, useEffect, useRef, useState, useCallback } from 'react';
import type { Alert, Event, WSMessage } from '../types';

type WSStatus = 'connecting' | 'connected' | 'disconnected';

interface WSContextValue {
  status: WSStatus;
  liveAlerts: Alert[];
  liveEvents: Event[];
  subscribe: (topic: string) => void;
  clearAlerts: () => void;
}

const WSContext = createContext<WSContextValue>({
  status: 'disconnected',
  liveAlerts: [],
  liveEvents: [],
  subscribe: () => {},
  clearAlerts: () => {},
});

const WS_URL = (import.meta.env.VITE_WS_URL ?? `ws://${window.location.host}`) + '/api/v1/ws';
const MAX_LIVE = 50; // Keep last 50 live items

export const WSProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [status, setStatus] = useState<WSStatus>('disconnected');
  const [liveAlerts, setLiveAlerts] = useState<Alert[]>([]);
  const [liveEvents, setLiveEvents] = useState<Event[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectRef = useRef<number>(0);
  const mountedRef = useRef(true);

  const connect = useCallback(() => {
    const token = localStorage.getItem('crsp_token');
    if (!token) return;

    const url = `${WS_URL}?token=${token}`;
    setStatus('connecting');

    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onopen = () => {
      if (!mountedRef.current) return;
      setStatus('connected');
      reconnectRef.current = 0;
      // Subscribe to all topics
      ws.send(JSON.stringify({ type: 'subscribe', topic: 'alerts' }));
      ws.send(JSON.stringify({ type: 'subscribe', topic: 'events' }));
    };

    ws.onmessage = (e) => {
      if (!mountedRef.current) return;
      try {
        const msg: WSMessage = JSON.parse(e.data);
        if (msg.type === 'pong') return;
        if (msg.topic === 'alerts') {
          setLiveAlerts((prev) => [msg.data as Alert, ...prev].slice(0, MAX_LIVE));
        } else if (msg.topic === 'events') {
          setLiveEvents((prev) => [msg.data as Event, ...prev].slice(0, MAX_LIVE));
        }
      } catch { /* ignore malformed */ }
    };

    ws.onclose = () => {
      if (!mountedRef.current) return;
      setStatus('disconnected');
      // Exponential backoff reconnect
      const delay = Math.min(1000 * 2 ** reconnectRef.current, 30000);
      reconnectRef.current++;
      setTimeout(connect, delay);
    };

    ws.onerror = () => ws.close();
  }, []);

  // Ping every 25s to keep connection alive
  useEffect(() => {
    const id = setInterval(() => {
      if (wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: 'ping' }));
      }
    }, 25000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    connect();
    return () => {
      mountedRef.current = false;
      wsRef.current?.close();
    };
  }, [connect]);

  const subscribe = useCallback((topic: string) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'subscribe', topic }));
    }
  }, []);

  const clearAlerts = useCallback(() => setLiveAlerts([]), []);

  return (
    <WSContext.Provider value={{ status, liveAlerts, liveEvents, subscribe, clearAlerts }}>
      {children}
    </WSContext.Provider>
  );
};

export const useWS = () => useContext(WSContext);
