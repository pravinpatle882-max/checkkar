import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, Bot, FilePlus2, Flag, Link2, RefreshCw, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import AiExplanationCard from "../components/AiExplanationCard";
import EmptyState from "../components/EmptyState";
import RiskGauge from "../components/RiskGauge";
import SeverityBadge from "../components/SeverityBadge";
import { TableSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";

const SAMPLE_URLS = [
  { label: "Safe URL", url: "https://docs.python.org/3/library/urllib.parse.html?highlight=2026" },
  { label: "Suspicious URL", url: "https://bit.ly/3xY9kLm" },
  { label: "Phishing URL", url: "http://paypal-verify-login.9x8k2m.xyz/account/confirm?id=998123" },
];

export default function UrlScannerPage() {
  const toast = useToast();
  const navigate = useNavigate();

  const [urlInput, setUrlInput] = useState("");
  const [userId, setUserId] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);

  const [explaining, setExplaining] = useState(false);
  const [explanation, setExplanation] = useState(null);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [feedbackOpen, setFeedbackOpen] = useState(false);
  const [feedbackChoice, setFeedbackChoice] = useState("safe");
  const [feedbackComment, setFeedbackComment] = useState("");
  const [submittingFeedback, setSubmittingFeedback] = useState(false);

  const [history, setHistory] = useState({ items: [], total: 0, page: 1, total_pages: 1 });
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");

  const loadHistory = async (page = 1) => {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      const res = await api.getUrlHistory(page, 10);
      setHistory(res);
    } catch (err) {
      const msg = err.message || "Failed to load URL scan history.";
      setHistoryError(msg);
      toast.error(msg);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    loadHistory(1);
  }, []);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!urlInput.trim()) {
      toast.error("Please enter a URL to scan.");
      return;
    }
    setScanning(true);
    setExplanation(null);
    try {
      const payload = {
        url: urlInput.trim(),
        user_id: userId.trim() || null,
        source_ip: sourceIp.trim() || null,
      };
      const res = await api.scanUrl(payload);
      setResult(res);
      setFeedbackOpen(false);
      setFeedbackComment("");
      setFeedbackChoice(res.label === "phishing" ? "safe" : "phishing");
      toast.success(`URL scan complete: ${res.verdict || res.label.toUpperCase()} (${res.risk_percentage}% risk)`);
      loadHistory(1);
    } catch (err) {
      toast.error(err.message || "URL scan failed.");
    } finally {
      setScanning(false);
    }
  };

  const handleExplain = async () => {
    if (!result) return;
    setExplaining(true);
    try {
      const exp = await api.explain({ event_type: "url", event_id: result.id });
      setExplanation(exp);
      toast.success(`Explanation generated (${exp.source})`);
    } catch (err) {
      toast.error(err.message || "Failed to generate explanation.");
    } finally {
      setExplaining(false);
    }
  };

  const handleFeedbackSubmit = async (e) => {
    e.preventDefault();
    if (!result) return;
    setSubmittingFeedback(true);
    try {
      await api.submitFeedback({
        scan_id: result.id,
        user_says: feedbackChoice,
        comment: feedbackComment.trim() || null,
      });
      toast.success("Thank you! Feedback saved for future retraining.");
      setFeedbackOpen(false);
      setFeedbackComment("");
    } catch (err) {
      toast.error(err.message || "Failed to submit feedback.");
    } finally {
      setSubmittingFeedback(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!result) return;
    setGeneratingReport(true);
    try {
      const incidents = await api.correlateIncidents();
      const matched = incidents.find((inc) =>
        (inc.involved_events || []).some((ev) => ev.event_type === "url" && ev.event_id === result.id)
      );
      if (!matched) {
        toast.info(
          "No correlated multi-layer incident links this single URL scan yet. Add a Login or Network scan with the same user_id/source_ip to correlate and export a report."
        );
        return;
      }
      const rep = await api.generateReport(matched.id);
      toast.success(`Incident Report #${rep.id} generated!`);
      navigate("/reports");
    } catch (err) {
      toast.error(err.message || "Unable to generate incident report.");
    } finally {
      setGeneratingReport(false);
    }
  };

  const contribData = (result?.top_5_contributions || []).map((c) => ({
    name: c.label,
    contribution: c.contribution,
    impact: c.impact,
  }));

  return (
    <div className="space-y-6">
      {/* Scanner Form */}
      <div className="glass-card p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">Static Phishing URL Inspector</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Analyzes 24 lexical, entropy &amp; Tranco features locally—never visits or resolves the target URL.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {SAMPLE_URLS.map((s) => (
              <button
                key={s.label}
                type="button"
                onClick={() => setUrlInput(s.url)}
                className="btn-secondary py-1.5 px-3 text-xs"
              >
                Try: {s.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleScan} className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Link2 className="absolute left-3.5 top-3 h-4 w-4 text-slate-400" />
              <input
                type="text"
                className="cyber-input pl-10 font-mono-num"
                placeholder="https://example.com/login or suspicious URL..."
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                required
              />
            </div>
            <button type="submit" disabled={scanning} className="btn-primary shrink-0 px-6">
              <Search className="h-4 w-4" />
              {scanning ? "Scanning..." : "Scan URL"}
            </button>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <input
              type="text"
              className="cyber-input text-xs"
              placeholder="Optional user_id (for correlation, e.g. demo.victim)"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
            />
            <input
              type="text"
              className="cyber-input font-mono-num text-xs"
              placeholder="Optional source_ip (for correlation, e.g. 185.220.101.45)"
              value={sourceIp}
              onChange={(e) => setSourceIp(e.target.value)}
            />
          </div>
        </form>

        {scanning && (
          <div className="mt-4 space-y-2 rounded-lg border border-cyan-500/30 bg-cyan-500/5 p-3">
            <div className="flex items-center justify-between text-xs font-mono-num text-cyan-400">
              <span>Extracting 24 static URL features &amp; running Hybrid ML + Threat Intel...</span>
              <span>SAFE STATIC MODE</span>
            </div>
            <div className="relative h-1.5 overflow-hidden rounded-full bg-slate-800">
              <div className="animate-scan-beam h-full w-1/3 rounded-full bg-cyan-400" />
            </div>
          </div>
        )}
      </div>

      {/* Scan Result */}
      {result && (
        <div className="space-y-6">
          <div className="grid gap-6 lg:grid-cols-3">
            {/* Risk Gauge & Verdict */}
            <div className="glass-card min-w-0 flex flex-col items-center justify-between p-6 text-center">
              <div className="flex flex-wrap items-center justify-center gap-2">
                {result.verdict === "Phishing" || result.label === "phishing" ? (
                  <ShieldAlert className="h-5 w-5 text-rose-500" />
                ) : result.verdict_display === "Safe" ? (
                  <ShieldCheck className="h-5 w-5 text-emerald-500" />
                ) : (
                  <ShieldCheck className="h-5 w-5 text-sky-500" />
                )}
                {(result.verdict_display || result.verdict) && (
                  <span
                    className={`rounded-full border px-3 py-0.5 text-sm font-bold tracking-wide ${
                      result.verdict === "Phishing"
                        ? "border-red-500/40 bg-red-500/15 text-red-600 dark:text-red-300"
                        : result.verdict === "Suspicious"
                          ? "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                          : result.verdict_display === "Safe"
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            : "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300"
                    }`}
                  >
                    {result.verdict_display || result.verdict}
                  </span>
                )}
                <span className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  ({result.label})
                </span>
                <SeverityBadge severity={result.severity} />
              </div>

              {Array.isArray(result.rule_signals) && result.rule_signals.length > 0 && (
                <div className="mt-2.5 flex flex-wrap justify-center gap-1.5">
                  {result.rule_signals.map((sig, idx) => (
                    <span
                      key={idx}
                      className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-700 dark:text-cyan-300"
                    >
                      {sig}
                    </span>
                  ))}
                </div>
              )}

              {Array.isArray(result.data_sources) && result.data_sources.length > 0 && (
                <div className="mt-2 flex flex-wrap items-center justify-center gap-1">
                  <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Sources:
                  </span>
                  {result.data_sources.map((src, idx) => (
                    <span
                      key={idx}
                      className="rounded border border-slate-300/80 bg-slate-100 px-2 py-0.5 font-mono-num text-[10px] text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300"
                    >
                      {src}
                    </span>
                  ))}
                </div>
              )}

              <div className="my-4">
                <RiskGauge value={result.risk_percentage} label="Final Risk" mode="risk" size={156} />
              </div>

              <p className="mb-3 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                This is a prediction, not a guarantee
              </p>

              <div className="w-full space-y-2 text-xs text-slate-500 dark:text-slate-400">
                {result.ml_probability !== undefined && (
                  <div className="flex justify-between rounded bg-slate-100 px-3 py-1.5 dark:bg-slate-900/70">
                    <span>Raw ML Probability</span>
                    <span className="font-mono-num font-semibold text-cyan-600 dark:text-cyan-400">
                      {result.ml_probability}%
                    </span>
                  </div>
                )}
                <div className="flex justify-between rounded bg-slate-100 px-3 py-1.5 dark:bg-slate-900/70">
                  <span>Domain Age (RDAP)</span>
                  <span className="font-mono-num font-semibold text-slate-900 dark:text-white">
                    {result.domain_age_days !== null && result.domain_age_days !== undefined
                      ? `${result.domain_age_days} days`
                      : "Unknown"}
                  </span>
                </div>
                <div className="flex justify-between rounded bg-slate-100 px-3 py-1.5 dark:bg-slate-900/70">
                  <span>Model Confidence</span>
                  <span className="font-mono-num font-semibold text-slate-900 dark:text-white">
                    {result.confidence}%
                  </span>
                </div>
                <div className="truncate rounded bg-slate-100 px-3 py-1.5 font-mono-num dark:bg-slate-900/70" title={result.url}>
                  {result.url}
                </div>
              </div>

              <div className="mt-4 flex w-full flex-col gap-2 sm:flex-row">
                <button onClick={handleExplain} disabled={explaining} className="btn-primary flex-1 text-xs">
                  <Bot className="h-4 w-4" />
                  {explaining ? "Explaining..." : "Explain with AI"}
                </button>
                <button
                  onClick={handleGenerateReport}
                  disabled={generatingReport}
                  className="btn-secondary flex-1 text-xs"
                >
                  <FilePlus2 className="h-4 w-4" />
                  {generatingReport ? "Working..." : "Generate Report"}
                </button>
              </div>

              <button
                type="button"
                onClick={() => setFeedbackOpen((o) => !o)}
                className="mt-2.5 inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-cyan-500"
              >
                <Flag className="h-3.5 w-3.5" />
                Report wrong result
              </button>

              {feedbackOpen && (
                <form
                  onSubmit={handleFeedbackSubmit}
                  className="mt-3 w-full space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-left text-xs dark:border-slate-800 dark:bg-slate-900/70"
                >
                  <div className="font-semibold text-slate-700 dark:text-slate-200">
                    What should this URL be marked as?
                  </div>
                  <div className="flex gap-3">
                    <label className="flex items-center gap-1.5">
                      <input
                        type="radio"
                        name="user_says"
                        value="safe"
                        checked={feedbackChoice === "safe"}
                        onChange={(e) => setFeedbackChoice(e.target.value)}
                      />
                      Safe
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="radio"
                        name="user_says"
                        value="phishing"
                        checked={feedbackChoice === "phishing"}
                        onChange={(e) => setFeedbackChoice(e.target.value)}
                      />
                      Phishing
                    </label>
                  </div>
                  <input
                    type="text"
                    className="cyber-input py-1.5 text-xs"
                    placeholder="Optional comment..."
                    value={feedbackComment}
                    onChange={(e) => setFeedbackComment(e.target.value)}
                  />
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setFeedbackOpen(false)}
                      className="btn-secondary py-1 px-2.5 text-xs"
                    >
                      Cancel
                    </button>
                    <button type="submit" disabled={submittingFeedback} className="btn-primary py-1 px-3 text-xs">
                      {submittingFeedback ? "Saving..." : "Submit"}
                    </button>
                  </div>
                </form>
              )}
            </div>

            {/* Top 5 Feature Contributions Bar Chart */}
            <div className="glass-card min-w-0 p-6 lg:col-span-2">
              <h3 className="mb-1 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
                Top 5 Feature Contributions (Local Random Forest Explainability)
              </h3>
              <p className="mb-4 text-xs text-slate-500">
                Positive values push risk higher toward Phishing; negative values push toward Legitimate.
              </p>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={contribData} layout="vertical" margin={{ left: 8, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                    <XAxis type="number" tick={{ fontSize: 11, fill: "#94a3b8" }} unit="%" />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={145}
                      tick={{ fontSize: 11, fill: "#94a3b8" }}
                    />
                    <ReferenceLine x={0} stroke="#64748b" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1222",
                        borderColor: "rgba(6,182,212,0.3)",
                        borderRadius: "0.75rem",
                        color: "#f8fafc",
                      }}
                    />
                    <Bar dataKey="contribution" name="Risk Impact (%)" radius={[4, 4, 4, 4]}>
                      {contribData.map((entry, i) => (
                        <Cell
                          key={i}
                          fill={entry.contribution >= 0 ? "#ef4444" : "#10b981"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {explanation && <AiExplanationCard explanation={explanation} />}

          {/* Full Extracted Features Table */}
          <div className="glass-card p-5">
            <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
              All {Object.keys(result.extracted_features || {}).length} Extracted Static Features
            </h3>
            <div className="grid gap-2.5 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4">
              {Object.entries(result.extracted_features || {}).map(([feat, val]) => (
                <div
                  key={feat}
                  className="flex items-center justify-between rounded-lg border border-slate-200/80 bg-slate-50 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-900/60"
                >
                  <span className="truncate text-slate-600 dark:text-slate-300">{feat}</span>
                  <span className="font-mono-num font-semibold text-cyan-600 dark:text-cyan-400">{val}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Scan History Table */}
      <div className="glass-card p-5">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
            URL Scan History ({history.total})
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
          <TableSkeleton rows={4} cols={5} />
        ) : historyError ? (
          <EmptyState
            icon={AlertTriangle}
            title="Unable to load URL history"
            description={historyError}
            action={
              <button onClick={() => loadHistory(history.page)} className="btn-primary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Retry
              </button>
            }
          />
        ) : history.items.length === 0 ? (
          <EmptyState
            icon={Link2}
            title="No URL scans recorded yet"
            description="Submit a URL above or try one of the 3 sample presets to inspect lexical phishing risk."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs uppercase text-slate-500 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 pr-4">ID</th>
                  <th className="py-2.5 pr-4">URL</th>
                  <th className="py-2.5 pr-4">Verdict</th>
                  <th className="py-2.5 pr-4">Risk</th>
                  <th className="py-2.5 pr-4">Severity</th>
                  <th className="py-2.5">Linked User / IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {history.items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50 dark:hover:bg-slate-900/40">
                    <td className="font-mono-num py-2.5 pr-4 text-xs">#{item.id}</td>
                    <td className="max-w-xs truncate py-2.5 pr-4 font-mono-num text-xs" title={item.url}>
                      {item.url}
                    </td>
                    <td className="py-2.5 pr-4 font-medium uppercase text-xs">{item.label}</td>
                    <td className="font-mono-num py-2.5 pr-4 text-xs">{item.risk_percentage}%</td>
                    <td className="py-2.5 pr-4">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="font-mono-num py-2.5 text-xs text-slate-500">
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
