import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { useAuth } from "./context/AuthContext";
import AuthPage from "./pages/AuthPage";
import DashboardPage from "./pages/DashboardPage";
import LoginMonitorPage from "./pages/LoginMonitorPage";
import ModelPerformancePage from "./pages/ModelPerformancePage";
import NetworkAnalyzerPage from "./pages/NetworkAnalyzerPage";
import ReportsPage from "./pages/ReportsPage";
import SettingsPage from "./pages/SettingsPage";
import ThreatIntelPage from "./pages/ThreatIntelPage";
import UrlScannerPage from "./pages/UrlScannerPage";

function ProtectedRoute({ children }) {
  const { isAuthenticated, authLoading } = useAuth();
  if (authLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#050914] text-xs font-mono-num text-cyan-400">
        Verifying session...
      </div>
    );
  }
  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }
  return children;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<AuthPage initialMode="login" />} />
      <Route path="/register" element={<AuthPage initialMode="register" />} />
      <Route path="/verify-email" element={<AuthPage initialMode="verify" />} />
      <Route path="/reset-password" element={<AuthPage initialMode="reset" />} />

      <Route
        element={
          <ProtectedRoute>
            <Layout />
          </ProtectedRoute>
        }
      >
        <Route path="/" element={<DashboardPage />} />
        <Route path="/url-scanner" element={<UrlScannerPage />} />
        <Route path="/network-analyzer" element={<NetworkAnalyzerPage />} />
        <Route path="/login-monitor" element={<LoginMonitorPage />} />
        <Route path="/threat-intelligence" element={<ThreatIntelPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/models" element={<ModelPerformancePage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
