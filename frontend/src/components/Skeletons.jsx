import React from "react";

export function CardSkeleton({ rows = 3 }) {
  return (
    <div className="glass-card animate-pulse p-5 space-y-3">
      <div className="h-4 w-1/3 rounded bg-slate-200 dark:bg-slate-800" />
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-3.5 w-full rounded bg-slate-200/80 dark:bg-slate-800/80" />
      ))}
    </div>
  );
}

export function TableSkeleton({ rows = 5, cols = 5 }) {
  return (
    <div className="glass-card animate-pulse p-5 space-y-3">
      <div className="h-4 w-48 rounded bg-slate-200 dark:bg-slate-800" />
      <div className="space-y-2.5 pt-2">
        {Array.from({ length: rows }).map((_, r) => (
          <div key={r} className="grid gap-3" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
            {Array.from({ length: cols }).map((__, c) => (
              <div key={c} className="h-4 rounded bg-slate-200/70 dark:bg-slate-800/70" />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
