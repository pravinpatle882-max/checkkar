import React, { useEffect, useState } from "react";
import { AlertTriangle, Copy, Download, FileText, RefreshCw } from "lucide-react";
import { api } from "../api/client";
import EmptyState from "../components/EmptyState";
import SeverityBadge from "../components/SeverityBadge";
import { CardSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";

export default function ReportsPage() {
  const toast = useToast();

  const [reports, setReports] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [downloadingId, setDownloadingId] = useState(null);

  const [severityFilter, setSeverityFilter] = useState("all");
  const [dateFilter, setDateFilter] = useState("");

  const loadReports = async () => {
    setLoading(true);
    setError("");
    try {
      const list = await api.getReports();
      setReports(list);
      if (list.length > 0 && (!selected || !list.some((r) => r.id === selected.id))) {
        setSelected(list[0]);
      } else if (list.length === 0) {
        setSelected(null);
      }
    } catch (err) {
      const msg = err.message || "Failed to load incident reports.";
      setError(msg);
      toast.error(msg);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
  }, []);

  const filteredReports = reports.filter((r) => {
    if (severityFilter !== "all" && r.severity.toLowerCase() !== severityFilter) {
      return false;
    }
    if (dateFilter && !r.timestamp.startsWith(dateFilter)) {
      return false;
    }
    return true;
  });

  const handleDownloadPdf = async (reportId) => {
    setDownloadingId(reportId);
    try {
      await api.downloadReportPdf(reportId);
      toast.success(`Downloaded cybershield_report_${reportId}.pdf`);
    } catch (err) {
      toast.error(err.message || "PDF download failed.");
    } finally {
      setDownloadingId(null);
    }
  };

  const handleCopySummary = async () => {
    if (!selected) return;
    const text = [
      `CyberShield AI Incident Report #${selected.id} (Incident #${selected.incident_id})`,
      `Severity: ${selected.severity} | Combined Risk: ${selected.ml_scores?.combined_score ?? 0}/100`,
      `Summary: ${selected.evidence?.summary || ""}`,
      `What Was Detected: ${selected.ai_explanation?.what_was_detected || ""}`,
      `Why Dangerous: ${selected.ai_explanation?.why_it_is_dangerous || ""}`,
      `Recommended Actions:\n- ${(selected.recommended_actions || []).join("\n- ")}`,
    ].join("\n");
    try {
      await navigator.clipboard.writeText(text);
      toast.success("Report summary copied to clipboard.");
    } catch {
      toast.error("Clipboard access blocked by browser.");
    }
  };

  if (loading) {
    return (
      <div className="grid gap-6 lg:grid-cols-3">
        <CardSkeleton rows={5} />
        <div className="lg:col-span-2">
          <CardSkeleton rows={8} />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <EmptyState
        icon={AlertTriangle}
        title="Unable to load incident reports"
        description={error}
        action={
          <button onClick={loadReports} className="btn-primary text-xs">
            <RefreshCw className="h-3.5 w-3.5" /> Retry
          </button>
        }
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Filter Bar */}
      <div className="glass-card flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <select
            className="cyber-input w-40 text-xs"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <input
            type="date"
            className="cyber-input w-44 text-xs"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
          />

          {(severityFilter !== "all" || dateFilter) && (
            <button
              onClick={() => {
                setSeverityFilter("all");
                setDateFilter("");
              }}
              className="btn-secondary py-2 px-3 text-xs"
            >
              Clear Filters
            </button>
          )}
        </div>
        <span className="font-mono-num text-xs text-slate-500">
          Showing {filteredReports.length} of {reports.length} report(s)
        </span>
      </div>

      {filteredReports.length === 0 ? (
        <EmptyState
          icon={FileText}
          title="No incident reports match"
          description="Generate a report from Threat Intelligence or clear the active filters."
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-3">
          {/* List */}
          <div className="min-w-0 space-y-3">
            {filteredReports.map((rep) => {
              const active = selected?.id === rep.id;
              return (
                <button
                  key={rep.id}
                  onClick={() => setSelected(rep)}
                  className={`w-full rounded-xl border p-4 text-left transition ${
                    active ? "border-cyan-500 bg-cyan-500/10 shadow-glow-sm" : "glass-card-hover"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-num text-xs font-bold text-cyan-500">REPORT #{rep.id}</span>
                    <SeverityBadge severity={rep.severity} />
                  </div>
                  <div className="mt-1.5 text-sm font-semibold">Incident #{rep.incident_id}</div>
                  <div className="mt-1 font-mono-num text-xs text-slate-500">
                    {new Date(rep.timestamp).toLocaleString()}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Detail View */}
          {selected && (
            <div className="glass-card min-w-0 space-y-5 p-6 lg:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
                <div>
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono-num text-sm font-bold text-cyan-500">
                      REPORT #{selected.id}
                    </span>
                    <SeverityBadge severity={selected.severity} />
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    Correlated Incident #{selected.incident_id} • {new Date(selected.timestamp).toLocaleString()}
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button onClick={handleCopySummary} className="btn-secondary text-xs">
                    <Copy className="h-4 w-4" /> Copy Summary
                  </button>
                  <button
                    onClick={() => handleDownloadPdf(selected.id)}
                    disabled={downloadingId === selected.id}
                    className="btn-primary text-xs"
                  >
                    <Download className="h-4 w-4" />
                    {downloadingId === selected.id ? "Downloading..." : "Download PDF"}
                  </button>
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-3 font-mono-num text-xs">
                <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900/70">
                  <div className="text-slate-500">Combined Risk</div>
                  <div className="mt-1 text-lg font-bold text-cyan-400">
                    {selected.ml_scores?.combined_score ?? 0}/100
                  </div>
                </div>
                <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900/70">
                  <div className="text-slate-500">User ID</div>
                  <div className="mt-1 font-semibold">{selected.evidence?.user_id || "—"}</div>
                </div>
                <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900/70">
                  <div className="text-slate-500">Source IP</div>
                  <div className="mt-1 font-semibold">{selected.evidence?.source_ip || "—"}</div>
                </div>
              </div>

              <div className="space-y-3 text-sm">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-500">
                  Explanation ({selected.ai_explanation?.source || "template"})
                </h3>
                <p className="text-slate-700 dark:text-slate-200">
                  <strong>Detected:</strong> {selected.ai_explanation?.what_was_detected}
                </p>
                <p className="text-slate-700 dark:text-slate-200">
                  <strong>Impact:</strong> {selected.ai_explanation?.why_it_is_dangerous}
                </p>
              </div>

              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-emerald-500">
                  Recommended Actions
                </h3>
                <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300">
                  {(selected.recommended_actions || []).map((act, i) => (
                    <li key={i}>{act}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
