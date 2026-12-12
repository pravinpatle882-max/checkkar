import React, { useEffect, useState } from "react";
import { AlertTriangle, BarChart3, Cpu, RefreshCw } from "lucide-react";
import { API_BASE_URL, api } from "../api/client";
import EmptyState from "../components/EmptyState";
import { CardSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";

const ALGO_DESCRIPTIONS = {
  phishing_url:
    "Ensemble of 200 decision trees trained on 17 static lexical & entropy URL features (length, dots, IP literal, @ symbol, HTTPS, suspicious keywords, TLD risk, domain Shannon entropy). Saabas tree-path decomposition explains every URL prediction locally.",
  suspicious_login:
    "Unsupervised Isolation Forest trained on normal diurnal login baselines, calibrated to a 0–100 anomaly score and combined with deterministic security rules (brute-force bursts, impossible travel, new device + country).",
  network_log:
    "Random Forest classifier combining packet-flow features (port risk, bytes/sec, TCP flags) with per-source behavioral aggregations (unique destination ports, repeated connection counts, byte z-scores) to detect port scans, spikes, brute force, and backdoor ports.",
};

export default function ModelPerformancePage() {
  const toast = useToast();
  const [models, setModels] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadMetrics = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await api.getModelMetrics();
      setModels(res.models || {});
    } catch (err) {
      const msg = err.message || "Failed to load model evaluation metrics.";
      setError(msg);
      toast.error(msg);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMetrics();
  }, []);

  if (loading) {
    return (
      <div className="grid gap-6 lg:grid-cols-3">
        <CardSkeleton rows={7} />
        <CardSkeleton rows={7} />
        <CardSkeleton rows={7} />
      </div>
    );
  }

  if (error) {
    return (
      <EmptyState
        icon={AlertTriangle}
        title="Unable to load model metrics"
        description={error}
        action={
          <button onClick={loadMetrics} className="btn-primary text-xs">
            <RefreshCw className="h-3.5 w-3.5" /> Retry
          </button>
        }
      />
    );
  }

  const entries = Object.entries(models || {});
  if (entries.length === 0) {
    return (
      <EmptyState
        icon={BarChart3}
        title="No model metrics found"
        description="Run `python -m ml.train_all` in the backend to train models and generate evaluation metrics."
      />
    );
  }

  return (
    <div className="grid gap-6 lg:grid-cols-3">
      {entries.map(([key, m]) => (
        <div key={key} className="glass-card min-w-0 flex flex-col justify-between p-6 space-y-4">
          <div className="space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h2 className="text-base font-bold">{m.model_name || key}</h2>
                <span className="mt-1 inline-flex items-center gap-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-medium text-cyan-400">
                  <Cpu className="h-3 w-3" /> {m.algorithm}
                </span>
              </div>
              <span className="font-mono-num text-xs text-slate-500">
                {m.test_samples} test rows
              </span>
            </div>

            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              {ALGO_DESCRIPTIONS[key] || ""}
            </p>

            <div className="grid grid-cols-2 gap-2.5 font-mono-num text-xs">
              <div className="rounded-lg bg-slate-100 p-2.5 dark:bg-slate-900/70">
                <div className="text-slate-500">Accuracy</div>
                <div className="mt-0.5 text-lg font-bold text-cyan-500">
                  {((m.accuracy || 0) * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg bg-slate-100 p-2.5 dark:bg-slate-900/70">
                <div className="text-slate-500">F1-Score</div>
                <div className="mt-0.5 text-lg font-bold text-emerald-500">
                  {((m.f1_score || 0) * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg bg-slate-100 p-2.5 dark:bg-slate-900/70">
                <div className="text-slate-500">Precision</div>
                <div className="mt-0.5 font-bold">{((m.precision || 0) * 100).toFixed(2)}%</div>
              </div>
              <div className="rounded-lg bg-slate-100 p-2.5 dark:bg-slate-900/70">
                <div className="text-slate-500">Recall</div>
                <div className="mt-0.5 font-bold">{((m.recall || 0) * 100).toFixed(2)}%</div>
              </div>
            </div>
          </div>

          {m.confusion_matrix_image && (
            <div className="overflow-hidden rounded-xl border border-slate-200 bg-white p-2 dark:border-slate-800">
              <img
                src={`${API_BASE_URL}${m.confusion_matrix_image}`}
                alt={`${m.model_name} Confusion Matrix`}
                className="w-full rounded-lg object-contain"
              />
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
