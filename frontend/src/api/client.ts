// API client — all requests go through this module.
// Base URL reads from Vite's VITE_API_URL env or defaults to same-origin.
import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_URL ?? '';

export const api = axios.create({
  baseURL: `${API_BASE}/api/v1`,
  timeout: 10000,
});

// Inject JWT from localStorage on every request.
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('crsp_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// Redirect to login on 401.
api.interceptors.response.use(
  (r) => r,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem('crsp_token');
      localStorage.removeItem('crsp_user');
      window.location.href = '/login';
    }
    return Promise.reject(err);
  }
);

// ─── Auth ─────────────────────────────────────────────────────────────────────
export const authApi = {
  login: (username: string, password: string) =>
    api.post('/auth/login', { username, password }).then((r) => r.data),
  register: (username: string, password: string, role?: string) =>
    api.post('/auth/register', { username, password, role }).then((r) => r.data),
  me: () => api.get('/auth/me').then((r) => r.data),
};

// ─── Stats ────────────────────────────────────────────────────────────────────
export const statsApi = {
  get: () => api.get('/stats').then((r) => r.data),
  health: () => api.get('/health').then((r) => r.data),
};

// ─── Containers ───────────────────────────────────────────────────────────────
export const containersApi = {
  list: (params?: Record<string, string>) =>
    api.get('/containers', { params }).then((r) => r.data),
  getById: (id: string) => api.get(`/containers/${id}`).then((r) => r.data),
  processes: (id: string) => api.get(`/containers/${id}/processes`).then((r) => r.data),
};

// ─── Events ───────────────────────────────────────────────────────────────────
export const eventsApi = {
  list: (params?: Record<string, string | number>) =>
    api.get('/events', { params }).then((r) => r.data),
};

// ─── Alerts ───────────────────────────────────────────────────────────────────
export const alertsApi = {
  list: (params?: Record<string, string | number>) =>
    api.get('/alerts', { params }).then((r) => r.data),
  updateStatus: (id: string, status: string) =>
    api.patch(`/alerts/${id}/status`, { status }).then((r) => r.data),
};
