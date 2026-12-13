import React from "react";
import { Link } from "react-router-dom";
import { ArrowLeft, Mail, Shield, Trash2 } from "lucide-react";

function LegalShell({ title, subtitle, children }) {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-[#050914] dark:text-slate-100 cyber-grid-bg flex flex-col">
      <header className="border-b border-slate-200 bg-white/85 px-6 py-4 backdrop-blur-md dark:border-slate-800 dark:bg-[#080f1e]/90">
        <div className="mx-auto flex max-w-4xl items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-500">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-base font-bold tracking-tight">
                Check<span className="text-cyan-500">Kar</span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                Check any link before you click
              </div>
            </div>
          </Link>
          <Link to="/login" className="btn-secondary text-xs">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to App
          </Link>
        </div>
      </header>

      <main className="mx-auto w-full max-w-4xl flex-1 px-6 py-10">
        <div className="glass-card border-cyan-500/20 p-6 sm:p-8 space-y-6">
          <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
            <h1 className="text-2xl font-bold">{title}</h1>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{subtitle}</p>
          </div>
          <div className="space-y-5 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
            {children}
          </div>
        </div>
      </main>

      <footer className="border-t border-slate-200 bg-white/70 px-6 py-4 text-xs text-slate-500 dark:border-slate-800 dark:bg-[#080f1e]/80 dark:text-slate-400">
        <div className="mx-auto flex max-w-4xl flex-col items-center justify-between gap-2 sm:flex-row">
          <span>CheckKar is a beta educational tool. Results are predictions, not guarantees.</span>
          <nav className="flex items-center gap-4">
            <Link to="/privacy" className="hover:text-cyan-500">Privacy</Link>
            <Link to="/terms" className="hover:text-cyan-500">Terms</Link>
            <Link to="/contact" className="hover:text-cyan-500">Contact</Link>
          </nav>
        </div>
      </footer>
    </div>
  );
}

export function PrivacyPage() {
  return (
    <LegalShell
      title="Privacy Policy (Beta)"
      subtitle="Effective Date: [EDIT BEFORE LAUNCH] • Operator: CheckKar (checkkar.in)"
    >
      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">1. Data We Store</h2>
        <p>
          When you use CheckKar, we store only what is required to operate your account and security workspace:
        </p>
        <ul className="list-disc space-y-1 pl-5">
          <li>
            <strong>Account data:</strong> username, email address, bcrypt password hash, role, activation status, and
            authentication session/token hashes stored in <code className="font-mono-num">httpOnly</code> cookies.
          </li>
          <li>
            <strong>Scan &amp; analysis history:</strong> URLs you submit to the scanner, login feature evaluations,
            uploaded CSV network flow summaries, correlated security incidents, generated incident reports, and any
            optional feedback you submit.
          </li>
        </ul>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">2. Third-Party Services Used</h2>
        <p>
          CheckKar never fetches or visits scanned websites directly. Depending on deployment settings, the following
          external services may receive limited non-credential data:
        </p>
        <ul className="list-disc space-y-1 pl-5">
          <li>
            <strong>Google Gemini API:</strong> receives only pre-computed ML risk scores, feature contributions, and
            sanitized telemetry summaries to generate human-readable explanations (never user passwords or raw cookies).
          </li>
          <li>
            <strong>Authoritative IANA RDAP Registries:</strong> when external lookups are enabled, queried strictly with the
            registered domain name (never paths or query parameters) to check domain registration age.
          </li>
          <li>
            <strong>Google Safe Browsing Lookup API:</strong> when an API key is configured and lookups are enabled,
            receives only the registered domain name to check blocklists.
          </li>
          <li>
            <strong>OpenPhish / PhishTank Threat Feeds:</strong> downloaded periodically to an in-memory blocklist matched
            locally without querying third parties per scan.
          </li>
        </ul>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">3. 90-Day Data Retention</h2>
        <p>
          All scan history (URL scans, login analyses, network CSV summaries, correlated incidents, feedback, and
          generated reports) is automatically eligible for deletion after <strong>90 days</strong> via scheduled
          retention cleanup.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">4. How to Delete Your Account &amp; Data</h2>
        <p className="flex items-start gap-2">
          <Trash2 className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <span>
            You can permanently erase your account and all associated scan logs, incidents, reports, and feedback at any
            time from <strong>Settings &rarr; Delete my account and data</strong> (or by calling{" "}
            <code className="font-mono-num">DELETE /api/auth/me</code>). For manual deletion requests, email{" "}
            <span className="font-mono-num text-cyan-500">privacy@checkkar.in</span>{" "}
            <em>[EDIT CONTACT EMAIL BEFORE LAUNCH]</em>.
          </span>
        </p>
      </section>
    </LegalShell>
  );
}

export function TermsPage() {
  return (
    <LegalShell
      title="Terms of Use (Educational Beta)"
      subtitle="Effective Date: [EDIT BEFORE LAUNCH] • CheckKar (checkkar.in)"
    >
      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">1. Educational Beta Disclaimer</h2>
        <p>
          CheckKar is a beta educational tool designed to demonstrate explainable machine-learning threat analysis.{" "}
          <strong>All verdicts, risk percentages, and AI explanations are predictions, not security guarantees.</strong>{" "}
          Do not rely solely on CheckKar as your sole security control before opening suspicious files or entering
          sensitive credentials.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">2. Static URL Scope</h2>
        <p>
          CheckKar inspects URL lexical patterns, optional domain-age/threat-feed lookups, and user-submitted logs. It
          does not open target URLs in a sandboxed browser or inspect rendered webpage content, so malicious pages on
          legitimate free hosting platforms or newly compromised domains may not always be flagged.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">3. Acceptable Use</h2>
        <p>
          You agree not to upload sensitive personal data, passwords, private keys, or unauthorized third-party network
          captures, and not to attempt denial-of-service, scraping, or authentication bypass against CheckKar.{" "}
          <em>[ADD JURISDICTION / OWNER DETAILS BEFORE PUBLIC LAUNCH]</em>
        </p>
      </section>
    </LegalShell>
  );
}

export function ContactPage() {
  return (
    <LegalShell
      title="Contact & Beta Support"
      subtitle="Reach the CheckKar maintainer team (placeholder template — edit before launch)"
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-slate-100/70 p-4 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
            <Mail className="h-4 w-4 text-cyan-500" /> General &amp; Privacy Inquiries
          </div>
          <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
            Email: <span className="font-mono-num text-cyan-500">hello@checkkar.in</span>{" "}
            <em>[REPLACE WITH YOUR REAL EMAIL]</em>
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Beta invite approvals, false-positive feedback, or manual data removal requests.
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-slate-100/70 p-4 dark:border-slate-800 dark:bg-slate-900/70">
          <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
            <Shield className="h-4 w-4 text-cyan-500" /> Security Vulnerability Reports
          </div>
          <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
            Email: <span className="font-mono-num text-cyan-500">security@checkkar.in</span>{" "}
            <em>[REPLACE WITH YOUR REAL EMAIL]</em>
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Please report security issues privately rather than opening a public GitHub issue (see{" "}
            <code className="font-mono-num">SECURITY.md</code>).
          </p>
        </div>
      </div>

      <p className="text-xs text-slate-500 dark:text-slate-400">
        Operator placeholder: [Your Name / College / Project Team], [City, Country]. Edit{" "}
        <code className="font-mono-num">frontend/src/pages/LegalPages.jsx</code> with your actual contact details before
        public launch.
      </p>
    </LegalShell>
  );
}
