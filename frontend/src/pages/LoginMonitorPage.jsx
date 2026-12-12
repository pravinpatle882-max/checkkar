import React, { useEffect, useState } from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, UserCheck } from "lucide-react";
import { api } from "../api/client";
import EmptyState from "../components/EmptyState";
import RiskGauge from "../components/RiskGauge";
import SeverityBadge from "../components/SeverityBadge";
import { TableSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";

export default function LoginMonitorPage() {
  const toast = useToast();

  const [form, setForm] = useState({
    hour_of_day: 14,
    failed_attempts_10m: 0,
    new_device: false,
    new_country: false,
    distance_from_usual_km: 5,
    login_frequency: 3,
    user_id: "",
    source_ip: "",
  });
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState(null);

  const [history, setHistory] = useState({ items: [], total: 0, page: 1, total_pages: 1 });
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");

  const loadHistory = async (page = 1) => {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      const res = await api.getLoginHistory(page, 10);
      setHistory(res);
    } catch (err) {
      const msg = err.message || "Failed to load login history.";
      setHistoryError(msg);
      toast.error(msg);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    loadHistory(1);
  }, []);

  const applyPreset = (type) => {
    if (type === "suspicious") {
      setForm((prev) => ({
        ...prev,
        hour_of_day: 3,
        failed_attempts_10m: 7,
        new_device: true,
        new_country: true,
        distance_from_usual_km: 6400,
        login_frequency: 15,
      }));
    } else {
      setForm((prev) => ({
        ...prev,
        hour_of_day: 14,
        failed_attempts_10m: 0,
        new_device: false,
        new_country: false,
        distance_from_usual_km: 3.5,
        login_frequency: 3,
      }));
    }
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const payload = {
        hour_of_day: Number(form.hour_of_day),
        failed_attempts_10m: Number(form.failed_attempts_10m),
        new_device: Boolean(form.new_device),
        new_country: Boolean(form.new_country),
        distance_from_usual_km: Number(form.distance_from_usual_km),
        login_frequency: Number(form.login_frequency),
        user_id: form.user_id.trim() || null,
        source_ip: form.source_ip.trim() || null,
      };
      const res = await api.analyzeLogin(payload);
      setResult(res);
      toast.success(
        `Login evaluated: ${res.anomaly_flag ? "ANOMALOUS" : "NORMAL"} (${res.risk_score}/100)`
      );
      loadHistory(1);
    } catch (err) {
      toast.error(err.message || "Login analysis failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Form */}
      <div className="glass-card p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold">Suspicious Login Detector</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Combines Isolation Forest behavioral scoring with transparent security rules.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => applyPreset("suspicious")}
              className="btn-secondary border-rose-500/40 text-xs text-rose-500 hover:bg-rose-500/10"
            >
              Simulate Suspicious Login
            </button>
            <button
              type="button"
              onClick={() => applyPreset("normal")}
              className="btn-secondary border-emerald-500/40 text-xs text-emerald-500 hover:bg-emerald-500/10"
            >
              Simulate Normal Login
            </button>
          </div>
        </div>

        <form onSubmit={handleAnalyze} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-500">Hour of Day (0–23)</label>
              <input
                type="number"
                min={0}
                max={23}
                className="cyber-input font-mono-num"
                value={form.hour_of_day}
                onChange={(e) => setForm({ ...form, hour_of_day: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-500">Failed Attempts (10m)</label>
              <input
                type="number"
                min={0}
                max={1000}
                className="cyber-input font-mono-num"
                value={form.failed_attempts_10m}
                onChange={(e) => setForm({ ...form, failed_attempts_10m: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-500">Distance From Usual (km)</label>
              <input
                type="number"
                min={0}
                max={25000}
                step="0.1"
                className="cyber-input font-mono-num"
                value={form.distance_from_usual_km}
                onChange={(e) => setForm({ ...form, distance_from_usual_km: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-500">24h Login Frequency</label>
              <input
                type="number"
                min={0}
                max={500}
                step="0.1"
                className="cyber-input font-mono-num"
                value={form.login_frequency}
                onChange={(e) => setForm({ ...form, login_frequency: e.target.value })}
                required
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4 items-center">
            <label className="flex items-center gap-2.5 rounded-lg border border-slate-200 px-3.5 py-2.5 text-sm dark:border-slate-800">
              <input
                type="checkbox"
                checked={form.new_device}
                onChange={(e) => setForm({ ...form, new_device: e.target.checked })}
                className="h-4 w-4 accent-cyan-500"
              />
              <span>New / Unrecognized Device</span>
            </label>

            <label className="flex items-center gap-2.5 rounded-lg border border-slate-200 px-3.5 py-2.5 text-sm dark:border-slate-800">
              <input
                type="checkbox"
                checked={form.new_country}
                onChange={(e) => setForm({ ...form, new_country: e.target.checked })}
                className="h-4 w-4 accent-cyan-500"
              />
              <span>New Country</span>
            </label>

            <input
              type="text"
              className="cyber-input text-xs"
              placeholder="Optional user_id"
              value={form.user_id}
              onChange={(e) => setForm({ ...form, user_id: e.target.value })}
            />
            <input
              type="text"
              className="cyber-input font-mono-num text-xs"
              placeholder="Optional source_ip"
              value={form.source_ip}
              onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
            />
          </div>

          <button type="submit" disabled={submitting} className="btn-primary">
            <UserCheck className="h-4 w-4" />
            {submitting ? "Evaluating..." : "Analyze Login Event"}
          </button>
        </form>
      </div>

      {/* Result */}
      {result && (
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="glass-card min-w-0 flex flex-col items-center justify-center p-6 text-center">
            <RiskGauge value={result.risk_score} label="Login Risk" mode="risk" size={156} />
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <SeverityBadge severity={result.severity} />
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                  result.anomaly_flag
                    ? "border-rose-500/40 bg-rose-500/15 text-rose-400"
                    : "border-emerald-500/40 bg-emerald-500/15 text-emerald-400"
                }`}
              >
                {result.anomaly_flag ? (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5" /> Anomaly Flagged
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5" /> Normal Behavior
                  </>
                )}
              </span>
            </div>
            <div className="mt-4 grid w-full grid-cols-2 gap-2 text-xs">
              <div className="rounded bg-slate-100 p-2 dark:bg-slate-900/70">
                <div className="text-slate-500">ML Score</div>
                <div className="font-mono-num font-bold">{result.ml_anomaly_score}</div>
              </div>
              <div className="rounded bg-slate-100 p-2 dark:bg-slate-900/70">
                <div className="text-slate-500">Rule Score</div>
                <div className="font-mono-num font-bold">{result.rule_score}</div>
              </div>
            </div>
          </div>

          <div className="glass-card min-w-0 p-6 lg:col-span-2">
            <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
              Human-Readable Detection Reasons
            </h3>
            <ul className="space-y-2.5">
              {(result.reasons || []).map((reason, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-2.5 rounded-lg border border-slate-200/80 bg-slate-50 p-3 text-sm dark:border-slate-800 dark:bg-slate-900/60"
                >
                  <AlertCircle
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      result.anomaly_flag ? "text-amber-500" : "text-emerald-500"
                    }`}
                  />
                  <span>{reason}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* History */}
      <div className="glass-card p-5">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
            Login Evaluation History ({history.total})
          </h3>
          <div className="flex items-center gap-2 text-xs">
            <button
              disabled={history.page <= 1}
              onClick={() => loadHistory(history.page - 1)}
              className="btn-secondary py-1 px-2.5 text-xs"
            >
              Prev
            </button>
            <span className="font-mono-num">
              {history.page} / {history.total_pages}
            </span>
            <button
              disabled={history.page >= history.total_pages}
              onClick={() => loadHistory(history.page + 1)}
              className="btn-secondary py-1 px-2.5 text-xs"
            >
              Next
            </button>
          </div>
        </div>

        {historyLoading ? (
          <TableSkeleton rows={4} cols={6} />
        ) : historyError ? (
          <EmptyState
            icon={AlertTriangle}
            title="Unable to load login history"
            description={historyError}
            action={
              <button onClick={() => loadHistory(history.page)} className="btn-primary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Retry
              </button>
            }
          />
        ) : history.items.length === 0 ? (
          <EmptyState
            icon={UserCheck}
            title="No login evaluations recorded yet"
            description="Use the presets above to test a suspicious or normal login event."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 uppercase text-slate-500 dark:border-slate-800">
                <tr>
                  <th className="py-2 pr-3">ID</th>
                  <th className="py-2 pr-3">Hour</th>
                  <th className="py-2 pr-3">Failed</th>
                  <th className="py-2 pr-3">New Dev / Country</th>
                  <th className="py-2 pr-3">Dist (km)</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">User / IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {history.items.map((item) => (
                  <tr key={item.id}>
                    <td className="font-mono-num py-2 pr-3">#{item.id}</td>
                    <td className="font-mono-num py-2 pr-3">{item.hour_of_day}:00</td>
                    <td className="font-mono-num py-2 pr-3">{item.failed_attempts_10m}</td>
                    <td className="py-2 pr-3">
                      {item.new_device ? "Dev✓" : "Dev–"} / {item.new_country ? "Country✓" : "Country–"}
                    </td>
                    <td className="font-mono-num py-2 pr-3">{item.distance_from_usual_km}</td>
                    <td className="font-mono-num py-2 pr-3 font-semibold">{item.risk_score}</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="font-mono-num py-2 text-slate-500">
                      {[item.user_id, item.source_ip].filter(Boolean).join(" • ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
