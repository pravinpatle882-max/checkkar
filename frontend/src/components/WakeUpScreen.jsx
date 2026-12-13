import React from "react";
import { Loader2, Server } from "lucide-react";

export default function WakeUpScreen({ wakeState }) {
  if (!wakeState?.waking) return null;

  const pct = Math.min(96, Math.max(8, Math.round((wakeState.elapsedSec / 90) * 100)));

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-md"
      role="status"
      aria-live="polite"
    >
      <div className="glass-card w-full max-w-md border-cyan-500/40 p-6 text-center shadow-glow">
        <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-400">
          <Server className="h-6 w-6 animate-pulse" />
        </div>

        <h2 className="text-lg font-bold text-white">
          Waking up the server, this can take up to a minute
        </h2>
        <p className="mt-2 text-xs leading-relaxed text-slate-300">
          CheckKar uses a free cloud server that sleeps after 15 minutes of inactivity. Your request is
          retrying automatically and will finish once the backend is ready.
        </p>

        <div className="mt-5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-500"
            style={{ width: `${pct}%` }}
          />
        </div>

        <div className="mt-3 flex items-center justify-between font-mono-num text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5 text-cyan-300">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            {wakeState.label || "Connecting..."}
          </span>
          <span>
            Retry #{wakeState.attempt} &bull; {Math.min(90, Math.round(wakeState.elapsedSec))}s / 90s
          </span>
        </div>
      </div>
    </div>
  );
}
