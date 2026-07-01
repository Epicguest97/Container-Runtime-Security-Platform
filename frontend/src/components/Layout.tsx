import React from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Box, ShieldAlert, Activity, Cpu,
  Network, LogOut, Shield, Wifi, WifiOff
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useWS } from '../contexts/WSContext';

const NAV = [
  { to: '/',           icon: LayoutDashboard, label: 'Dashboard'   },
  { to: '/containers', icon: Box,             label: 'Containers'  },
  { to: '/alerts',     icon: ShieldAlert,     label: 'Alerts',  badge: true },
  { to: '/events',     icon: Activity,        label: 'Events'      },
  { to: '/processes',  icon: Cpu,             label: 'Processes'   },
  { to: '/network',    icon: Network,         label: 'Network'     },
];

const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, logout } = useAuth();
  const { status, liveAlerts } = useWS();
  const navigate = useNavigate();

  const handleLogout = () => { logout(); navigate('/login'); };
  const openAlerts = liveAlerts.filter(a => a.status === 'OPEN' || !a.status).length;

  return (
    <div className="app-shell">
      {/* ── Topbar ── */}
      <header className="topbar">
        <div className="topbar-brand">
          <Shield size={22} />
          <span>CRSP</span>
          <span style={{ color: 'var(--text-muted)', fontWeight: 400, fontSize: '0.75rem' }}>
            Container Runtime Security Platform
          </span>
        </div>

        <div className="topbar-right">
          {status === 'connected'
            ? <span className="live-dot">LIVE</span>
            : <span className="ws-indicator disconnected"><WifiOff size={12} /> Offline</span>
          }
          <div className="topbar-user">
            <div className="avatar">{user?.username?.[0]?.toUpperCase() ?? 'U'}</div>
            <span>{user?.username ?? 'guest'}</span>
            <span style={{
              padding: '1px 6px', borderRadius: '4px', fontSize: '0.65rem',
              background: 'rgba(79,158,255,0.15)', color: 'var(--accent-blue)',
              fontWeight: 700, textTransform: 'uppercase'
            }}>{user?.role ?? 'viewer'}</span>
          </div>
          <button className="btn btn-ghost btn-icon" onClick={handleLogout} title="Logout">
            <LogOut size={15} />
          </button>
        </div>
      </header>

      {/* ── Sidebar ── */}
      <nav className="sidebar">
        <span className="sidebar-section-label">Navigation</span>
        {NAV.map(({ to, icon: Icon, label, badge }) => (
          <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) =>
            `nav-item ${isActive ? 'active' : ''}`
          }>
            <Icon size={16} />
            {label}
            {badge && openAlerts > 0 && (
              <span className="nav-badge">{openAlerts}</span>
            )}
          </NavLink>
        ))}

        <div className="sidebar-footer">
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', padding: '0 8px' }}>
            {status === 'connected'
              ? <><Wifi size={12} style={{ color: 'var(--accent-green)' }} /><span style={{ fontSize: '0.7rem', color: 'var(--accent-green)' }}>WebSocket connected</span></>
              : <><WifiOff size={12} style={{ color: 'var(--sev-critical)' }} /><span style={{ fontSize: '0.7rem', color: 'var(--sev-critical)' }}>WebSocket {status}</span></>
            }
          </div>
        </div>
      </nav>

      {/* ── Main Content ── */}
      <main className="main-content fade-in">
        {children}
      </main>
    </div>
  );
};

export default Layout;
