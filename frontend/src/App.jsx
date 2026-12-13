import React, { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { subscribeWakeState } from "./api/client";
import Layout from "./components/Layout";
import WakeUpScreen from "./components/WakeUpScreen";
import { useAuth } from "./context/AuthContext";
import AuthPage from "./pages/AuthPage";
import DashboardPage from "./pages/DashboardPage";
import LandingPage from "./pages/LandingPage";
import { ContactPage, PrivacyPage, TermsPage } from "./pages/LegalPages";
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

function HomeRoute() {
  const { isAuthenticated, authLoading } = useAuth();
  if (authLoading || !isAuthenticated) {
    return <LandingPage />;
  }
  return <Layout />;
}

export default function App() {
  const [wakeState, setWakeState] = useState({ waking: false, attempt: 1, elapsedSec: 0, label: "" });

  useEffect(() => subscribeWakeState(setWakeState), []);

  return (
    <>
      <WakeUpScreen wakeState={wakeState} />
      <Routes>
        <Route path="/login" element={<AuthPage initialMode="login" />} />
        <Route path="/register" element={<AuthPage initialMode="register" />} />
        <Route path="/verify-email" element={<AuthPage initialMode="verify" />} />
        <Route path="/reset-password" element={<AuthPage initialMode="reset" />} />

        <Route path="/privacy" element={<PrivacyPage />} />
        <Route path="/terms" element={<TermsPage />} />
        <Route path="/contact" element={<ContactPage />} />

        {/* Instant public landing page when logged out; Dashboard inside Layout when signed in */}
        <Route path="/" element={<HomeRoute />}>
          <Route index element={<DashboardPage />} />
        </Route>

        <Route
          element={
            <ProtectedRoute>
              <Layout />
            </ProtectedRoute>
          }
        >
          <Route path="/dashboard" element={<DashboardPage />} />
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
    </>
  );
}
