import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryProvider } from './features/query/QueryProvider';
import { AuthProvider } from './features/auth/AuthProvider';
import { ProtectedRoute } from './features/auth/ProtectedRoute';
import { AppShell } from './components/layout/AppShell';
import { Toaster } from './components/ui/sonner';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { Events } from './pages/Events';
import { EventDetail } from './pages/EventDetail';
import { Incidents } from './pages/Incidents';
import { IncidentDetail } from './pages/IncidentDetail';
import { Correlations } from './pages/Correlations';
import { RiskAnalytics } from './pages/RiskAnalytics';
import { AgentInvestigation } from './pages/AgentInvestigation';
import { Approvals } from './pages/Approvals';
import { AttackSimulator } from './pages/AttackSimulator';
import { Detectors } from './pages/Detectors';
import { MLStatus } from './pages/MLStatus';
import { AuditLog } from './pages/AuditLog';
import { UserManagement } from './pages/UserManagement';
import { SystemStatus } from './pages/SystemStatus';
import { Settings } from './pages/Settings';

export default function App() {
  return (
    <QueryProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route element={<ProtectedRoute />}>
              <Route element={<AppShell />}>
                <Route path="/" element={<Navigate to="/dashboard" replace />} />
                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/events" element={<Events />} />
                <Route path="/events/:eventId" element={<EventDetail />} />
                <Route path="/incidents" element={<Incidents />} />
                <Route path="/incidents/:incidentId" element={<IncidentDetail />} />
                <Route path="/correlations" element={<Correlations />} />
                <Route path="/risk" element={<RiskAnalytics />} />
                <Route path="/agents" element={<AgentInvestigation />} />
                <Route path="/approvals" element={<Approvals />} />
                <Route path="/simulate" element={<AttackSimulator />} />
                <Route path="/detectors" element={<Detectors />} />
                <Route path="/ml" element={<MLStatus />} />
                <Route path="/audit" element={<AuditLog />} />
                <Route path="/users" element={<UserManagement />} />
                <Route path="/system" element={<SystemStatus />} />
                <Route path="/settings" element={<Settings />} />
              </Route>
            </Route>
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
        <Toaster />
      </AuthProvider>
    </QueryProvider>
  );
}
