import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, Bot, Clock, FilePlus2, GitBranch, RefreshCw } from "lucide-react";
import { api } from "../api/client";
import AiExplanationCard from "../components/AiExplanationCard";
import EmptyState from "../components/EmptyState";
import SeverityBadge from "../components/SeverityBadge";
import { CardSkeleton } from "../components/Skeletons";
import { useToast } from "../context/ToastContext";

export default function ThreatIntelPage() {
  const toast = useToast();
  const navigate = useNavigate();

  const [incidents, setIncidents] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [correlating, setCorrelating] = useState(false);

  const [explanation, setExplanation] = useState(null);
  const [explaining, setExplaining] = useState(false);
  const [generatingReport, setGeneratingReport] = useState(false);

  const loadIncidents = async () => {
    setLoading(true);
    setError("");
    try {
      const list = await api.getIncidents();
      setIncidents(list);
      if (list.length > 0 && (!selected || !list.some((i) => i.id === selected.id))) {
        setSelected(list[0]);
      } else if (list.length === 0) {
        setSelected(null);
      }
    } catch (err) {
      const msg = err.message || "Failed to load correlated incidents.";
      setError(msg);
      toast.error(msg);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadIncidents();
  }, []);

  const handleSelect = async (inc) => {
    setExplanation(null);
    try {
      const full = await api.getIncident(inc.id);
      setSelected(full);
    } catch (err) {
      toast.error(err.message || "Failed to load incident details.");
    }
  };

  const handleCorrelate = async () => {
    setCorrelating(true);
    setExplanation(null);
    try {
      const list = await api.correlateIncidents();
      setIncidents(list);
      if (list.length > 0) setSelected(list[0]);
      toast.success(`Correlation complete: ${list.length} incident(s) active.`);
    } catch (err) {
      toast.error(err.message || "Correlation failed.");
    } finally {
      setCorrelating(false);
    }
  };

  const handleExplain = async () => {
    if (!selected) return;
    setExplaining(true);
    try {
      const exp = await api.explain({ event_type: "incident", event_id: selected.id });
      setExplanation(exp);
      toast.success(`Explanation ready (${exp.source})`);
    } catch (err) {
      toast.error(err.message || "Failed to explain incident.");
    } finally {
      setExplaining(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!selected) return;
    setGeneratingReport(true);
    try {
      const rep = await api.generateReport(selected.id);
      toast.success(`Incident Report #${rep.id} created!`);
      navigate("/reports");
    } catch (err) {
      toast.error(err.message || "Failed to generate report.");
    } finally {
      setGeneratingReport(false);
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
        title="Unable to load correlated incidents"
        description={error}
        action={
          <button onClick={loadIncidents} className="btn-primary text-xs">
            <RefreshCw className="h-3.5 w-3.5" /> Retry
          </button>
        }
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Correlated Attack Chains</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Links URL, Login, and Network events sharing user_id or source_ip within the correlation window.
          </p>
        </div>
        <button onClick={handleCorrelate} disabled={correlating} className="btn-primary text-xs">
          <RefreshCw className={`h-4 w-4 ${correlating ? "animate-spin" : ""}`} />
          {correlating ? "Correlating..." : "Re-run Correlation"}
        </button>
      </div>

      {incidents.length === 0 ? (
        <EmptyState
          icon={GitBranch}
          title="No correlated incidents detected yet"
          description="Load Demo Data in Settings (or scan linked URL, Login, and Network events with the same user_id/source_ip), then click Re-run Correlation."
          action={
            <button onClick={() => navigate("/settings")} className="btn-primary text-xs">
              Go to Settings → Load Demo Data
            </button>
          }
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-3">
          {/* Incident List */}
          <div className="min-w-0 space-y-3">
            {incidents.map((inc) => {
              const active = selected?.id === inc.id;
              return (
                <button
                  key={inc.id}
                  onClick={() => handleSelect(inc)}
                  className={`w-full rounded-xl border p-4 text-left transition ${
                    active
                      ? "border-cyan-500 bg-cyan-500/10 shadow-glow-sm"
                      : "glass-card-hover"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-num text-xs font-bold text-cyan-500">
                      INCIDENT #{inc.id}
                    </span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <div className="mt-2 flex items-center justify-between">
                    <span className="text-sm font-semibold truncate">
                      {inc.user_id || inc.source_ip || "Shared Entity"}
                    </span>
                    <span className="font-mono-num rounded bg-slate-900/80 px-2 py-0.5 text-xs font-bold text-white">
                      {inc.combined_score.toFixed(1)}
                    </span>
                  </div>
                  <p className="mt-1.5 line-clamp-2 text-xs text-slate-500 dark:text-slate-400">
                    {inc.summary}
                  </p>
                </button>
              );
            })}
          </div>

          {/* Detail View */}
          {selected && (
            <div className="min-w-0 space-y-6 lg:col-span-2">
              <div className="glass-card p-6">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono-num text-sm font-bold text-cyan-500">
                        INCIDENT #{selected.id}
                      </span>
                      <SeverityBadge severity={selected.severity} />
                      <span className="font-mono-num rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-bold text-cyan-400">
                        Combined Risk: {selected.combined_score}/100
                      </span>
                    </div>
                    <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{selected.summary}</p>
                    <div className="mt-2 flex flex-wrap gap-4 font-mono-num text-xs text-slate-500">
                      <span>user_id: {selected.user_id || "—"}</span>
                      <span>source_ip: {selected.source_ip || "—"}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button onClick={handleExplain} disabled={explaining} className="btn-primary text-xs">
                      <Bot className="h-4 w-4" />
                      {explaining ? "Explaining..." : "Explain with AI"}
                    </button>
                    <button
                      onClick={handleGenerateReport}
                      disabled={generatingReport}
                      className="btn-secondary text-xs"
                    >
                      <FilePlus2 className="h-4 w-4" />
                      {generatingReport ? "Generating..." : "Generate Report"}
                    </button>
                  </div>
                </div>

                {/* Vertical Timeline */}
                <div className="mt-5">
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Chronological Attack Timeline
                  </h3>
                  <div className="relative space-y-4 border-l-2 border-cyan-500/30 pl-5">
                    {(selected.timeline || []).map((step, idx) => (
                      <div key={idx} className="relative">
                        <span className="absolute -left-[27px] top-1.5 h-3 w-3 rounded-full border-2 border-cyan-400 bg-[#050914]" />
                        <div className="rounded-lg border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-900/60">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-mono-num text-[11px] font-bold uppercase text-cyan-500">
                                {step.event_type} #{step.event_id}
                              </span>
                              <SeverityBadge severity={step.severity} />
                            </div>
                            <span className="flex items-center gap-1 font-mono-num text-[11px] text-slate-500">
                              <Clock className="h-3 w-3" />
                              {new Date(step.timestamp).toLocaleString()}
                            </span>
                          </div>
                          <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-300">{step.summary}</p>
                          <div className="mt-1 font-mono-num text-[11px] text-slate-500">
                            Layer Risk Score: <span className="font-semibold text-slate-200">{step.risk_score}%</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Weighted Score Breakdown */}
                <div className="mt-6 rounded-xl border border-slate-200/80 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-900/60">
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Transparent Weighted Risk Breakdown
                  </h3>
                  <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-5 font-mono-num text-xs">
                    <div>
                      <div className="text-slate-500">URL Max ({selected.score_breakdown?.weights?.url})</div>
                      <div className="mt-0.5 text-sm font-bold">
                        {selected.score_breakdown?.layer_max_scores?.url ?? 0}%
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">Login Max ({selected.score_breakdown?.weights?.login})</div>
                      <div className="mt-0.5 text-sm font-bold">
                        {selected.score_breakdown?.layer_max_scores?.login ?? 0}%
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">Network Max ({selected.score_breakdown?.weights?.network})</div>
                      <div className="mt-0.5 text-sm font-bold">
                        {selected.score_breakdown?.layer_max_scores?.network ?? 0}%
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">Multi-Source Bonus</div>
                      <div className="mt-0.5 text-sm font-bold text-amber-500">
                        +{selected.score_breakdown?.multi_source_bonus ?? 0}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">Combined Risk</div>
                      <div className="mt-0.5 text-sm font-bold text-cyan-400">
                        {selected.score_breakdown?.combined_score ?? selected.combined_score}/100
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              {explanation && <AiExplanationCard explanation={explanation} />}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
