import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Compass,
  GitBranch,
  Radar,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import EmptyState from "../components/EmptyState";
import RiskGauge from "../components/RiskGauge";
import SeverityBadge from "../components/SeverityBadge";
import { CardSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";

const SEVERITY_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#10b981",
};

const DEMO_STEPS = [
  { step: 1, title: "Load Demo Data", desc: "Seed 7-day telemetry & a Critical 3-layer chain.", to: "/settings" },
  { step: 2, title: "Scan a Phishing URL", desc: "Inspect top-5 feature contributions & AI summary.", to: "/url-scanner" },
  { step: 3, title: "Simulate Suspicious Login", desc: "Test Isolation Forest + rule reasons.", to: "/login-monitor" },
  { step: 4, title: "Analyze Network CSV", desc: "Run sample log for port scans & data exfiltration.", to: "/network-analyzer" },
  { step: 5, title: "Inspect Correlated Attack", desc: "View the URL → Login → Network timeline.", to: "/threat-intelligence" },
  { step: 6, title: "Export PDF Report", desc: "Generate & download a formal ReportLab PDF.", to: "/reports" },
];

export default function DashboardPage() {
  const toast = useToast();
  const [summary, setSummary] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [walkthroughOpen, setWalkthroughOpen] = useState(true);

  const loadDashboard = async () => {
    setLoading(true);
    setError("");
    try {
      const [sumRes, alertRes] = await Promise.all([api.getDashboardSummary(), api.getRecentAlerts(10)]);
      setSummary(sumRes);
      setAlerts(alertRes.alerts || []);
    } catch (err) {
      setError(err.message || "Failed to load dashboard telemetry.");
      toast.error(err.message || "Failed to load dashboard telemetry.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <CardSkeleton rows={2} />
          <CardSkeleton rows={2} />
          <CardSkeleton rows={2} />
          <CardSkeleton rows={2} />
        </div>
        <div className="grid gap-6 lg:grid-cols-2">
          <CardSkeleton rows={6} />
          <CardSkeleton rows={6} />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <EmptyState
        icon={AlertTriangle}
        title="Unable to load dashboard telemetry"
        description={error}
        action={
          <button onClick={loadDashboard} className="btn-primary">
            <RefreshCw className="h-4 w-4" /> Retry
          </button>
        }
      />
    );
  }

  const severityData = Object.entries(summary?.severity_counts || {}).map(([name, value]) => ({
    name: name.charAt(0).toUpperCase() + name.slice(1),
    key: name,
    value,
  }));

  const threatTypeData = Object.entries(summary?.threat_counts_by_type || {}).map(([key, count]) => ({
    name: key.replace(/_/g, " "),
    count,
  }));

  return (
    <div className="space-y-6">
      {/* Collapsible Guided Demo Walkthrough */}
      <div className="glass-card border-cyan-500/30 p-4">
        <button
          type="button"
          onClick={() => setWalkthroughOpen((o) => !o)}
          className="flex w-full items-center justify-between text-left"
        >
          <div className="flex items-center gap-2.5">
            <Compass className="h-5 w-5 text-cyan-500" />
            <div>
              <span className="text-sm font-semibold text-slate-900 dark:text-white">
                Guided Live Demo Walkthrough (6 Steps)
              </span>
              <span className="ml-2 hidden text-xs text-slate-500 dark:text-slate-400 sm:inline">
                Follow these steps during your examiner presentation
              </span>
            </div>
          </div>
          {walkthroughOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </button>

        {walkthroughOpen && (
          <div className="mt-4 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {DEMO_STEPS.map((s) => (
              <Link
                key={s.step}
                to={s.to}
                className="group rounded-lg border border-slate-200 bg-slate-50/80 p-3 transition hover:border-cyan-500/50 dark:border-slate-800 dark:bg-slate-900/70"
              >
                <div className="flex items-center gap-2">
                  <span className="font-mono-num flex h-5 w-5 items-center justify-center rounded-full bg-cyan-500/20 text-xs font-bold text-cyan-500">
                    {s.step}
                  </span>
                  <span className="text-sm font-semibold group-hover:text-cyan-500">{s.title}</span>
                </div>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{s.desc}</p>
              </Link>
            ))}
          </div>
        )}
      </div>

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="glass-card-hover p-5 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Total Scans
            </p>
            <p className="font-mono-num mt-2 text-3xl font-bold">{summary.total_scans}</p>
            <p className="mt-1 text-xs text-slate-500">Across URL, Login &amp; Network</p>
          </div>
          <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3 text-cyan-500">
            <Radar className="h-6 w-6" />
          </div>
        </div>

        <div className="glass-card-hover p-5 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Threats Detected
            </p>
            <p className="font-mono-num mt-2 text-3xl font-bold text-rose-500">{summary.threats_detected}</p>
            <p className="mt-1 text-xs text-slate-500">ML-confirmed suspicious events</p>
          </div>
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-rose-500">
            <ShieldAlert className="h-6 w-6" />
          </div>
        </div>

        <div className="glass-card-hover p-5 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Correlated Incidents
            </p>
            <p className="font-mono-num mt-2 text-3xl font-bold text-amber-500">
              {summary.correlated_incidents}
            </p>
            <p className="mt-1 text-xs text-slate-500">Multi-layer attack chains</p>
          </div>
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-amber-500">
            <GitBranch className="h-6 w-6" />
          </div>
        </div>

        <div className="glass-card-hover p-4 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Security Health
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Weighted posture score (0–100)
            </p>
          </div>
          <RiskGauge value={summary.security_health_score} label="Health" mode="health" size={110} />
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-3">
        {/* 7-Day Trend Line Chart */}
        <div className="glass-card min-w-0 p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
              7-Day Scan &amp; Threat Trend
            </h2>
            <button onClick={loadDashboard} className="btn-secondary py-1 px-2.5 text-xs">
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={summary.trend_7_days}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                <XAxis dataKey="date" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#94a3b8" }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0b1222",
                    borderColor: "rgba(6,182,212,0.3)",
                    borderRadius: "0.75rem",
                    color: "#f8fafc",
                  }}
                />
                <Legend />
                <Line
                  type="monotone"
                  dataKey="total_scans"
                  name="Total Scans"
                  stroke="#06b6d4"
                  strokeWidth={2.5}
                  dot={{ r: 3 }}
                />
                <Line
                  type="monotone"
                  dataKey="threats_detected"
                  name="Threats Detected"
                  stroke="#ef4444"
                  strokeWidth={2.5}
                  dot={{ r: 3 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Donut Chart */}
        <div className="glass-card min-w-0 p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
            Severity Breakdown
          </h2>
          {summary.total_scans === 0 ? (
            <EmptyState
              icon={Activity}
              title="No scans yet"
              description="Load Demo Data in Settings or run a scan to populate severity distribution."
            />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={3}
                  >
                    {severityData.map((entry) => (
                      <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || "#06b6d4"} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0b1222",
                      borderColor: "rgba(6,182,212,0.3)",
                      borderRadius: "0.75rem",
                      color: "#f8fafc",
                    }}
                  />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Threats by Type + Recent Alerts */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="glass-card min-w-0 p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
            Threats Detected by Type
          </h2>
          {threatTypeData.every((d) => d.count === 0) ? (
            <EmptyState
              icon={Activity}
              title="No threat types recorded"
              description="Load Demo Data in Settings or scan a malicious URL, login, or network CSV."
            />
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatTypeData} layout="vertical" margin={{ left: 8, right: 12 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "#94a3b8" }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={112}
                    tick={{ fontSize: 11, fill: "#94a3b8" }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0b1222",
                      borderColor: "rgba(6,182,212,0.3)",
                      borderRadius: "0.75rem",
                      color: "#f8fafc",
                    }}
                  />
                  <Bar dataKey="count" name="Detections" fill="#06b6d4" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="glass-card min-w-0 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
              Recent Security Alerts
            </h2>
            <Link to="/threat-intelligence" className="text-xs font-medium text-cyan-500 hover:underline">
              View Correlations →
            </Link>
          </div>

          {alerts.length === 0 ? (
            <EmptyState
              icon={Activity}
              title="No active threat alerts"
              description="Seed demo data in Settings or scan a suspicious URL, login, or network CSV."
            />
          ) : (
            <div className="max-h-64 space-y-2.5 overflow-y-auto pr-1">
              {alerts.map((alert, idx) => (
                <div
                  key={`${alert.event_type}-${alert.event_id}-${idx}`}
                  className="flex items-start justify-between gap-3 rounded-lg border border-slate-200/80 bg-slate-50/80 p-3 dark:border-slate-800 dark:bg-slate-900/60"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono-num text-[10px] font-semibold uppercase text-cyan-500">
                        {alert.event_type}
                      </span>
                      <span className="truncate text-sm font-medium">{alert.title}</span>
                    </div>
                    <p className="mt-1 truncate text-xs text-slate-500 dark:text-slate-400">{alert.detail}</p>
                    <div className="mt-1 flex flex-wrap gap-3 font-mono-num text-[11px] text-slate-400">
                      {alert.user_id && <span>user: {alert.user_id}</span>}
                      {alert.source_ip && <span>ip: {alert.source_ip}</span>}
                    </div>
                  </div>
                  <SeverityBadge severity={alert.severity} />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
