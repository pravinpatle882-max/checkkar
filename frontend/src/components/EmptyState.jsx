import React from "react";
import { ShieldCheck } from "lucide-react";

export default function EmptyState({ icon: Icon = ShieldCheck, title, description, action }) {
  return (
    <div className="glass-card flex flex-col items-center justify-center px-6 py-12 text-center">
      <div className="mb-3 rounded-full border border-cyan-500/30 bg-cyan-500/10 p-3 text-cyan-500">
        <Icon className="h-7 w-7" />
      </div>
      <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
      {description && (
        <p className="mt-1.5 max-w-md text-sm text-slate-500 dark:text-slate-400">{description}</p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
