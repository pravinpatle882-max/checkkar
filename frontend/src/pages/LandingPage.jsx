import React from "react";
import { Link } from "react-router-dom";
import { ArrowRight, BrainCircuit, GitBranch, Link2, Network, Shield, UserCheck } from "lucide-react";

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-[#050914] text-slate-100 cyber-grid-bg flex flex-col">
      <header className="border-b border-slate-800/90 bg-[#080f1e]/90 px-6 py-4 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-400 shadow-glow-sm">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-lg font-bold tracking-tight">
                Check<span className="text-cyan-400">Kar</span>
              </div>
              <div className="text-[11px] text-cyan-300/80">Check any link before you click</div>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <Link to="/login" className="btn-secondary text-xs sm:text-sm">
              Sign In
            </Link>
            <Link to="/register" className="btn-primary text-xs sm:text-sm">
              Request Beta Access
            </Link>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-12 sm:py-16">
        <div className="mx-auto max-w-3xl text-center">
          <span className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
            Free Educational Security Beta &bull; checkkar.in
          </span>
          <h1 className="mt-5 text-3xl font-extrabold tracking-tight text-white sm:text-5xl">
            Check any link before you click
          </h1>
          <p className="mt-4 text-base leading-relaxed text-slate-300 sm:text-lg">
            <strong>CheckKar</strong> statically inspects suspicious URLs, login anomalies, and network log captures
            using trained Scikit-Learn ML models and transparent risk rules—without ever opening or executing untrusted
            links.
          </p>
          <div className="mt-8 flex flex-wrap justify-center gap-4">
            <Link to="/login" className="btn-primary px-6 py-3 text-sm">
              Open Scanner Console <ArrowRight className="h-4 w-4" />
            </Link>
            <Link to="/register" className="btn-secondary px-6 py-3 text-sm">
              Create Beta Account
            </Link>
          </div>
        </div>

        <div className="mt-14 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="glass-card border-cyan-500/20 p-5">
            <Link2 className="h-6 w-6 text-cyan-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Phishing URL ML</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Scores 24 lexical and domain-reputation features plus typosquat and shared-platform checks with per-feature
              explanations.
            </p>
          </div>

          <div className="glass-card border-cyan-500/20 p-5">
            <UserCheck className="h-6 w-6 text-amber-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Login Anomaly Monitor</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Combines Isolation Forest behavioral scoring with deterministic checks for new countries, failed bursts, and
              impossible travel.
            </p>
          </div>

          <div className="glass-card border-cyan-500/20 p-5">
            <Network className="h-6 w-6 text-rose-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Network CSV Analyzer</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Detects port scans, unusual destination ports, repeated attempts, and traffic spikes from uploaded flow
              CSV logs.
            </p>
          </div>

          <div className="glass-card border-cyan-500/20 p-5">
            <GitBranch className="h-6 w-6 text-emerald-400" />
            <h2 className="mt-3 text-sm font-semibold text-white">Correlation &amp; AI Reports</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Links multi-layer events into scored incidents, generates Gemini or template explanations, and exports PDF
              incident reports.
            </p>
          </div>
        </div>

        <div className="mt-10 glass-card border-slate-800 p-5 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between text-xs text-slate-400">
          <span className="flex items-center gap-2">
            <BrainCircuit className="h-4 w-4 text-cyan-400 shrink-0" />
            Invite-only public beta protects free hosting capacity. Static string analysis never visits scanned sites.
          </span>
          <Link to="/privacy" className="text-cyan-400 hover:underline shrink-0">
            Read 90-day privacy &amp; deletion policy &rarr;
          </Link>
        </div>
      </main>

      <footer className="border-t border-slate-800/90 bg-[#080f1e]/80 px-6 py-4 text-xs text-slate-400">
        <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-2 sm:flex-row">
          <span>CheckKar is a beta educational tool. Results are predictions, not guarantees.</span>
          <nav className="flex items-center gap-4">
            <Link to="/privacy" className="hover:text-cyan-400">Privacy</Link>
            <Link to="/terms" className="hover:text-cyan-400">Terms</Link>
            <Link to="/contact" className="hover:text-cyan-400">Contact</Link>
          </nav>
        </div>
      </footer>
    </div>
  );
}
