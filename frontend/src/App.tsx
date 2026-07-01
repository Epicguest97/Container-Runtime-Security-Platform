import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { WSProvider } from './contexts/WSContext';
import Layout from './components/Layout';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Containers from './pages/Containers';
import Alerts from './pages/Alerts';
import Events from './pages/Events';
import Processes from './pages/Processes';
import Network from './pages/Network';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 30_000,
    },
  },
});

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isAuthenticated } = useAuth();
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />;
};

const AppRoutes: React.FC = () => {
  const { isAuthenticated } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={
        isAuthenticated ? <Navigate to="/" replace /> : <Login />
      } />
      <Route path="/*" element={
        <ProtectedRoute>
          <WSProvider>
            <Layout>
              <Routes>
                <Route path="/"           element={<Dashboard />} />
                <Route path="/containers" element={<Containers />} />
                <Route path="/alerts"     element={<Alerts />} />
                <Route path="/events"     element={<Events />} />
                <Route path="/processes"  element={<Processes />} />
                <Route path="/network"    element={<Network />} />
                <Route path="*"           element={<Navigate to="/" replace />} />
              </Routes>
            </Layout>
          </WSProvider>
        </ProtectedRoute>
      } />
    </Routes>
  );
};

const App: React.FC = () => (
  <QueryClientProvider client={queryClient}>
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  </QueryClientProvider>
);

export default App;
