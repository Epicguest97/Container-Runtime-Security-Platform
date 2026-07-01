import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, AlertCircle } from 'lucide-react';
import { authApi } from '../api/client';
import { useAuth } from '../contexts/AuthContext';

const Login: React.FC = () => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const { login } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (mode === 'login') {
        const data = await authApi.login(username, password);
        login(data.token, data.user);
        navigate('/');
      } else {
        await authApi.register(username, password);
        const data = await authApi.login(username, password);
        login(data.token, data.user);
        navigate('/');
      }
    } catch (err: any) {
      setError(err.response?.data?.error ?? 'Authentication failed. Check credentials or server status.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-logo">
          <div className="login-logo-icon">
            <Shield size={24} color="white" />
          </div>
          <div style={{ textAlign: 'center' }}>
            <div className="login-title">CRSP Platform</div>
            <div className="login-subtitle">Container Runtime Security</div>
          </div>
        </div>

        {/* Mode Tabs */}
        <div style={{
          display: 'flex', gap: '4px', background: 'var(--bg-surface)',
          padding: '4px', borderRadius: 'var(--radius)', marginBottom: '20px'
        }}>
          {(['login', 'register'] as const).map((m) => (
            <button key={m} onClick={() => { setMode(m); setError(''); }}
              style={{
                flex: 1, padding: '6px', borderRadius: '6px', border: 'none',
                background: mode === m ? 'var(--accent-blue)' : 'transparent',
                color: mode === m ? 'white' : 'var(--text-muted)',
                fontSize: '0.78rem', fontWeight: 600, cursor: 'pointer',
                transition: 'all 0.2s',
                textTransform: 'capitalize'
              }}>
              {m}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">Username</label>
            <input className="input" type="text" autoComplete="username"
              placeholder="Enter username"
              value={username} onChange={(e) => setUsername(e.target.value)} required />
          </div>
          <div className="form-group">
            <label className="form-label">Password</label>
            <input className="input" type="password" autoComplete="current-password"
              placeholder={mode === 'register' ? 'Min 8 characters' : 'Enter password'}
              value={password} onChange={(e) => setPassword(e.target.value)} required />
          </div>

          {error && (
            <div className="form-error">
              <AlertCircle size={12} />
              {error}
            </div>
          )}

          <button className="btn btn-primary" type="submit"
            disabled={loading}
            style={{ width: '100%', marginTop: '16px', justifyContent: 'center', padding: '10px' }}>
            {loading
              ? <><div className="spinner" style={{ width: 14, height: 14, borderWidth: 2 }} /> Processing…</>
              : mode === 'login' ? 'Sign In' : 'Create Account'
            }
          </button>
        </form>

        {mode === 'register' && (
          <p style={{ textAlign: 'center', fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '12px' }}>
            First registered user becomes admin automatically.
          </p>
        )}
      </div>
    </div>
  );
};

export default Login;
