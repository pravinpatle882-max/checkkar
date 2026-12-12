import React from "react";
import { Bot, CheckCircle2, Cpu, ShieldAlert } from "lucide-react";
import SeverityBadge from "./SeverityBadge";

/**
 * Renders the fixed 4-section response from POST /api/explain:
 * what_was_detected, why_it_is_dangerous, severity, recommended_actions, source ("gemini" | "template")
 */
export default function AiExplanationCard({ explanation }) {
  if (!explanation) return null;
  const isGemini = String(explanation.source).toLowerCase() === "gemini";

  return (
    <div className="glass-card border-cyan-500/30 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div className="flex items-center gap-2">
          <Bot className="h-5 w-5 text-cyan-500" />
          <h3 className="text-base font-semibold">AI Threat Explanation</h3>
        </div>
        <div className="flex items-center gap-2">
          <SeverityBadge severity={explanation.severity} />
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
              isGemini
                ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-600 dark:text-cyan-300"
                : "border-indigo-500/40 bg-indigo-500/15 text-indigo-600 dark:text-indigo-300"
            }`}
          >
            <Cpu className="h-3 w-3" />
            {isGemini ? "Gemini" : "Template"}
          </span>
        </div>
      </div>

      <div className="space-y-4 text-sm">
        <div>
          <p className="mb-1 text-xs font-semibold uppercase tracking-wider text-cyan-600 dark:text-cyan-400">
            1. What Was Detected
          </p>
          <p className="leading-relaxed text-slate-700 dark:text-slate-200">{explanation.what_was_detected}</p>
        </div>

        <div>
          <p className="mb-1 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400">
            <ShieldAlert className="h-3.5 w-3.5" />
            2. Why It Is Dangerous
          </p>
          <p className="leading-relaxed text-slate-700 dark:text-slate-200">{explanation.why_it_is_dangerous}</p>
        </div>

        <div>
          <p className="mb-1 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            3. Assessed Severity
          </p>
          <SeverityBadge severity={explanation.severity} />
        </div>

        <div>
          <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
            4. Recommended Actions
          </p>
          <ul className="space-y-1.5">
            {(explanation.recommended_actions || []).map((action, idx) => (
              <li key={idx} className="flex items-start gap-2 text-slate-700 dark:text-slate-200">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                <span>{action}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
