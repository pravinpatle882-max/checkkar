import React from "react";

const SEVERITY_MAP = {
  critical: {
    label: "Critical",
    classes: "border-red-500/40 bg-red-500/15 text-red-600 dark:text-red-300",
    dot: "bg-red-500",
  },
  high: {
    label: "High",
    classes: "border-orange-500/40 bg-orange-500/15 text-orange-600 dark:text-orange-300",
    dot: "bg-orange-500",
  },
  medium: {
    label: "Medium",
    classes: "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-400",
  },
  low: {
    label: "Low",
    classes: "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
    dot: "bg-emerald-500",
  },
};

export default function SeverityBadge({ severity = "low", className = "" }) {
  const key = String(severity || "low").toLowerCase();
  const cfg = SEVERITY_MAP[key] || SEVERITY_MAP.low;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide ${cfg.classes} ${className}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${cfg.dot}`} />
      {cfg.label}
    </span>
  );
}
