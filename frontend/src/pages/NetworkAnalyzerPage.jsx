import React, { useEffect, useRef, useState } from "react";
import { AlertTriangle, Bot, FileSpreadsheet, Network, RefreshCw, UploadCloud } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import AiExplanationCard from "../components/AiExplanationCard";
import EmptyState from "../components/EmptyState";
import SeverityBadge from "../components/SeverityBadge";
import { TableSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";
import { SAMPLE_NETWORK_CSV } from "../data/sampleNetworkLogs";

export default function NetworkAnalyzerPage() {
  const toast = useToast();
  const fileInputRef = useRef(null);

  const [dragActive, setDragActive] = useState(false);
  const [userId, setUserId] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [explaining, setExplaining] = useState(false);

  const [history, setHistory] = useState({ items: [], total: 0 });
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");

  const loadHistory = async () => {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      const res = await api.getNetworkHistory(1, 10);
      setHistory(res);
    } catch (err) {
      const msg = err.message || "Failed to load network history.";
      setHistoryError(msg);
      toast.error(msg);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const uploadCsvFile = async (file) => {
    if (!file) return;
    setAnalyzing(true);
    setExplanation(null);
    try {
      const formData = new FormData();
      formData.append("file", file);
      if (userId.trim()) formData.append("user_id", userId.trim());
      if (sourceIp.trim()) formData.append("source_ip", sourceIp.trim());

      const res = await api.analyzeNetwork(formData);
      setResult(res);
      toast.success(`Analyzed ${res.total_rows} flows: ${res.malicious_rows} malicious detected.`);
      loadHistory();
    } catch (err) {
      toast.error(err.message || "Network CSV analysis failed.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSampleLog = () => {
    const blob = new Blob([SAMPLE_NETWORK_CSV], { type: "text/csv" });
    const sampleFile = new File([blob], "sample_network_logs.csv", { type: "text/csv" });
    uploadCsvFile(sampleFile);
  };

  const handleExplain = async () => {
    if (!result) return;
    setExplaining(true);
    try {
      const exp = await api.explain({ event_type: "network", event_id: result.id });
      setExplanation(exp);
      toast.success(`Explanation generated (${exp.source})`);
    } catch (err) {
      toast.error(err.message || "Failed to explain network log.");
    } finally {
      setExplaining(false);
    }
  };

  const threatData = Object.entries(result?.threat_breakdown || {}).map(([key, count]) => ({
    name: key.replace(/_/g, " "),
    count,
  }));

  return (
    <div className="space-y-6">
      {/* Upload Card */}
      <div className="glass-card p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold">Network Flow CSV Analyzer</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Required CSV columns: timestamp, src_ip, dst_ip, dst_port, protocol, bytes, duration, flags
            </p>
          </div>
          <button type="button" onClick={handleSampleLog} disabled={analyzing} className="btn-primary text-xs">
            <FileSpreadsheet className="h-4 w-4" />
            Use Sample Log (30 Flows)
          </button>
        </div>

        <div className="mb-4 grid gap-3 sm:grid-cols-2">
          <input
            type="text"
            className="cyber-input text-xs"
            placeholder="Optional user_id for correlation"
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
          />
          <input
            type="text"
            className="cyber-input font-mono-num text-xs"
            placeholder="Optional source_ip for correlation"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
          />
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) uploadCsvFile(dropped);
          }}
          onClick={() => fileInputRef.current?.click()}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition ${
            dragActive
              ? "border-cyan-400 bg-cyan-500/10"
              : "border-slate-300 hover:border-cyan-500/50 dark:border-slate-700"
          }`}
        >
          <UploadCloud className="mb-2 h-8 w-8 text-cyan-500" />
          <p className="text-sm font-medium">
            {analyzing ? "Analyzing network flows..." : "Drag & drop a network CSV file here, or click to browse"}
          </p>
          <p className="mt-1 text-xs text-slate-500">Detects port scanning, traffic spikes, brute-force attempts &amp; backdoor ports</p>
          <input
            ref={fileInputRef}
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) uploadCsvFile(file);
              e.target.value = "";
            }}
          />
        </div>
      </div>

      {/* Results */}
      {result && (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="glass-card p-5">
              <p className="text-xs uppercase text-slate-500">Total Flows</p>
              <p className="font-mono-num mt-1 text-2xl font-bold">{result.total_rows}</p>
            </div>
            <div className="glass-card p-5">
              <p className="text-xs uppercase text-slate-500">Malicious Flows</p>
              <p className="font-mono-num mt-1 text-2xl font-bold text-rose-500">{result.malicious_rows}</p>
            </div>
            <div className="glass-card p-5">
              <p className="text-xs uppercase text-slate-500">Normal Flows</p>
              <p className="font-mono-num mt-1 text-2xl font-bold text-emerald-500">{result.normal_rows}</p>
            </div>
            <div className="glass-card flex items-center justify-between p-5">
              <div>
                <p className="text-xs uppercase text-slate-500">Capture Risk</p>
                <div className="mt-1 flex items-center gap-2">
                  <span className="font-mono-num text-xl font-bold">{result.risk_score}%</span>
                  <SeverityBadge severity={result.severity} />
                </div>
              </div>
              <button onClick={handleExplain} disabled={explaining} className="btn-primary py-2 px-3 text-xs">
                <Bot className="h-4 w-4" />
                {explaining ? "..." : "Explain"}
              </button>
            </div>
          </div>

          {explanation && <AiExplanationCard explanation={explanation} />}

          <div className="grid gap-6 lg:grid-cols-3">
            <div className="glass-card min-w-0 p-5">
              <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
                Threat-Type Breakdown
              </h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threatData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                    <XAxis dataKey="name" tick={{ fontSize: 10, fill: "#94a3b8" }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#94a3b8" }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1222",
                        borderColor: "rgba(6,182,212,0.3)",
                        borderRadius: "0.75rem",
                        color: "#f8fafc",
                      }}
                    />
                    <Bar dataKey="count" name="Flows" fill="#f97316" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="glass-card min-w-0 p-5 lg:col-span-2">
              <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
                Flagged Connections ({result.flagged_rows.length})
              </h3>
              {result.flagged_rows.length === 0 ? (
                <EmptyState
                  icon={Network}
                  title="No malicious connections flagged"
                  description="All uploaded network flows aligned with normal baseline traffic."
                />
              ) : (
                <div className="max-h-72 overflow-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 uppercase text-slate-500 dark:border-slate-800">
                      <tr>
                        <th className="py-2 pr-3">Src IP → Dst IP:Port</th>
                        <th className="py-2 pr-3">Bytes</th>
                        <th className="py-2 pr-3">Flags</th>
                        <th className="py-2 pr-3">Threats</th>
                        <th className="py-2 pr-3">Risk</th>
                        <th className="py-2">Explanation</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                      {result.flagged_rows.map((row) => (
                        <tr key={row.row_index}>
                          <td className="font-mono-num py-2 pr-3 whitespace-nowrap">
                            {row.src_ip} → {row.dst_ip}:{row.dst_port}
                          </td>
                          <td className="font-mono-num py-2 pr-3">{row.bytes.toLocaleString()}</td>
                          <td className="font-mono-num py-2 pr-3">{row.flags}</td>
                          <td className="py-2 pr-3">
                            <div className="flex flex-wrap gap-1">
                              {row.threat_types.map((t) => (
                                <span key={t} className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-400">
                                  {t}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td className="py-2 pr-3">
                            <SeverityBadge severity={row.risk_score >= 80 ? "critical" : "high"} />
                          </td>
                          <td className="py-2 text-slate-500 dark:text-slate-300">{row.explanation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* History */}
      <div className="glass-card p-5">
        <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
          Network Analysis History ({history.total})
        </h3>
        {historyLoading ? (
          <TableSkeleton rows={3} cols={5} />
        ) : historyError ? (
          <EmptyState
            icon={AlertTriangle}
            title="Unable to load network history"
            description={historyError}
            action={
              <button onClick={loadHistory} className="btn-primary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Retry
              </button>
            }
          />
        ) : history.items.length === 0 ? (
          <EmptyState
            icon={Network}
            title="No network logs analyzed yet"
            description="Click 'Use Sample Log' or upload a CSV above to inspect packet flows."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs uppercase text-slate-500 dark:border-slate-800">
                <tr>
                  <th className="py-2 pr-4">ID</th>
                  <th className="py-2 pr-4">Filename</th>
                  <th className="py-2 pr-4">Malicious / Total</th>
                  <th className="py-2 pr-4">Max Risk</th>
                  <th className="py-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {history.items.map((item) => (
                  <tr key={item.id}>
                    <td className="font-mono-num py-2 pr-4 text-xs">#{item.id}</td>
                    <td className="font-mono-num py-2 pr-4 text-xs">{item.filename}</td>
                    <td className="font-mono-num py-2 pr-4 text-xs">
                      {item.malicious_rows} / {item.total_rows}
                    </td>
                    <td className="font-mono-num py-2 pr-4 text-xs">{item.risk_score}%</td>
                    <td className="py-2">
                      <SeverityBadge severity={item.severity} />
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
