import React from "react";

/**
 * Radial SVG Gauge for 0-100 scores.
 * mode="risk": high values are red/critical, low values are green.
 * mode="health": high values are green/cyan, low values are red.
 */
export default function RiskGauge({ value = 0, label = "Risk Score", mode = "risk", size = 140 }) {
  const clamped = Math.max(0, Math.min(100, Number(value) || 0));
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  let strokeColor = "#06b6d4";
  if (mode === "risk") {
    if (clamped >= 80) strokeColor = "#ef4444";
    else if (clamped >= 55) strokeColor = "#f97316";
    else if (clamped >= 30) strokeColor = "#f59e0b";
    else strokeColor = "#10b981";
  } else {
    if (clamped >= 80) strokeColor = "#10b981";
    else if (clamped >= 55) strokeColor = "#06b6d4";
    else if (clamped >= 30) strokeColor = "#f59e0b";
    else strokeColor = "#ef4444";
  }

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg className="-rotate-90" width={size} height={size}>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="transparent"
            stroke="currentColor"
            className="text-slate-200 dark:text-slate-800"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="transparent"
            stroke={strokeColor}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono-num text-2xl font-bold text-slate-900 dark:text-white">
            {clamped.toFixed(1)}
            <span className="text-xs font-normal text-slate-400">%</span>
          </span>
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {label}
          </span>
        </div>
      </div>
    </div>
  );
}
