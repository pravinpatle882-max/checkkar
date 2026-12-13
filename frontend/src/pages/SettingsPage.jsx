import React, { useEffect, useState } from "react";
import { AlertTriangle, Bot, CheckCircle2, Database, LogOut, Moon, RefreshCw, Sun, Trash2, User } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import { useToast } from "../context/ToastContext";

export default function SettingsPage() {
  const { user, logout, deleteAccount } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const toast = useToast();

  const [seeding, setSeeding] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [reloadingDemo, setReloadingDemo] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [deleteAccountOpen, setDeleteAccountOpen] = useState(false);
  const [deletingAccount, setDeletingAccount] = useState(false);
  const [healthInfo, setHealthInfo] = useState(null);

  useEffect(() => {
    let active = true;
    api
      .health()
      .then((res) => {
        if (active) setHealthInfo(res);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const handleSeed = async () => {
    setSeeding(true);
    try {
      const res = await api.seedDemo();
      toast.success(
        `Demo seeded! ${res.url_scans_total} URLs, ${res.login_analyses_total} logins, ${res.correlated_incidents_total} correlated incidents.`
      );
    } catch (err) {
      toast.error(err.message || "Failed to seed demo data.");
    } finally {
      setSeeding(false);
    }
  };

  const handleResetAndReseed = async () => {
    setReloadingDemo(true);
    try {
      await api.resetDemo();
      const res = await api.seedDemo();
      toast.success(
        `Demo reset & re-seeded! ${res.url_scans_total} URLs, ${res.login_analyses_total} logins, ${res.correlated_incidents_total} correlated incidents.`
      );
    } catch (err) {
      toast.error(err.message || "Failed to reset and re-seed demo data.");
    } finally {
      setReloadingDemo(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    try {
      await api.resetDemo();
      setConfirmOpen(false);
      toast.success("All telemetry logs, correlated incidents, and reports have been cleared.");
    } catch (err) {
      toast.error(err.message || "Failed to reset data.");
    } finally {
      setResetting(false);
    }
  };

  const handleDeleteAccount = async () => {
    setDeletingAccount(true);
    try {
      await deleteAccount();
      toast.success("Your account and all scan history have been permanently deleted.");
    } catch (err) {
      toast.error(err.message || "Failed to delete account.");
      setDeletingAccount(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      {/* Local Threat Feed Status Banner */}
      {healthInfo && !healthInfo.threat_feed_loaded && (
        <div className="glass-card border-amber-500/40 bg-amber-500/10 p-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
            <div className="text-sm">
              <div className="font-semibold text-amber-700 dark:text-amber-300">
                Threat feed not loaded: detection is limited to ML and rules
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                Place a real OpenPhish or PhishTank URL list in{" "}
                <code className="font-mono-num rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-amber-300">
                  backend/ml/data/known_phishing_urls.txt
                </code>{" "}
                and restart the backend (see <code className="font-mono-num">README.md</code> for download commands and usage terms).
              </p>
            </div>
          </div>
        </div>
      )}

      {healthInfo && healthInfo.threat_feed_loaded && (
        <div className="glass-card border-emerald-500/30 bg-emerald-500/5 px-4 py-3">
          <div className="flex items-center gap-2.5 text-xs text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
            <span>
              Local phishing threat feed active (
              <span className="font-mono-num font-semibold">{healthInfo.threat_feed_count}</span> URLs loaded in memory).
            </span>
          </div>
        </div>
      )}

      {/* Analyst Profile */}
      <div className="glass-card p-6">
        <div className="mb-4 flex items-center gap-2.5">
          <User className="h-5 w-5 text-cyan-500" />
          <h2 className="text-base font-semibold">Analyst Profile</h2>
        </div>
        <div className="grid gap-3 sm:grid-cols-3 text-sm">
          <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">Username</div>
            <div className="mt-0.5 font-mono-num font-semibold">{user?.username || "—"}</div>
          </div>
          <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">Email</div>
            <div className="mt-0.5 truncate font-semibold">{user?.email || "—"}</div>
            <div className="mt-1 text-[11px]">
              {user?.email_verified ? (
                <span className="text-emerald-500 font-medium">Verified</span>
              ) : (
                <button
                  type="button"
                  onClick={() =>
                    api
                      .resendVerification(user.email)
                      .then(() => toast.success("Verification email sent (check console log in dev)."))
                      .catch((e) => toast.error(e.message || "Unable to send email."))
                  }
                  className="text-amber-500 hover:underline"
                >
                  Unverified — resend link
                </button>
              )}
            </div>
          </div>
          <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900/70">
            <div className="text-xs text-slate-500">Role</div>
            <div className="mt-0.5 uppercase font-mono-num font-semibold text-cyan-500">
              {user?.role || "analyst"}
            </div>
          </div>
        </div>
      </div>

      {/* Appearance */}
      <div className="glass-card flex items-center justify-between p-6">
        <div>
          <h2 className="text-base font-semibold">Interface Theme</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Switch between Cyber Dark and Clean Light mode.
          </p>
        </div>
        <button onClick={toggleTheme} className="btn-secondary">
          {theme === "dark" ? (
            <>
              <Sun className="h-4 w-4 text-amber-400" /> Switch to Light Mode
            </>
          ) : (
            <>
              <Moon className="h-4 w-4 text-cyan-500" /> Switch to Dark Mode
            </>
          )}
        </button>
      </div>

      {/* Demo Data Management (development only) */}
      {healthInfo?.environment !== "production" && (
        <div className="glass-card p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <Database className="h-5 w-5 text-cyan-500" />
            <div>
              <h2 className="text-base font-semibold">Live Demo Data Controls</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Seeds 7-day telemetry evaluated by the real ML models plus a Critical 3-layer correlated incident.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              onClick={handleSeed}
              disabled={seeding || resetting || reloadingDemo}
              className="btn-primary"
            >
              <Database className="h-4 w-4" />
              {seeding ? "Seeding Demo Telemetry..." : "Load Demo Data"}
            </button>
            <button
              onClick={handleResetAndReseed}
              disabled={seeding || resetting || reloadingDemo}
              className="btn-secondary border-cyan-500/40 text-cyan-600 hover:bg-cyan-500/10 dark:text-cyan-300"
            >
              <RefreshCw className={`h-4 w-4 ${reloadingDemo ? "animate-spin" : ""}`} />
              {reloadingDemo ? "Resetting & Re-seeding..." : "Reset and Re-seed Demo"}
            </button>
            <button
              onClick={() => setConfirmOpen(true)}
              disabled={seeding || resetting || reloadingDemo}
              className="btn-secondary border-rose-500/40 text-rose-500 hover:bg-rose-500/10"
            >
              <Trash2 className="h-4 w-4" />
              Reset Data
            </button>
          </div>
        </div>
      )}

      {/* Gemini Note */}
      <div className="glass-card border-cyan-500/25 p-6">
        <div className="flex items-start gap-3">
          <Bot className="mt-0.5 h-5 w-5 shrink-0 text-cyan-500" />
          <div className="text-sm">
            <h2 className="font-semibold">Gemini AI Explanation &amp; Template Fallback</h2>
            <p className="mt-1 leading-relaxed text-slate-600 dark:text-slate-300">
              When <code className="font-mono-num rounded bg-slate-800 px-1.5 py-0.5 text-xs text-cyan-300">GEMINI_API_KEY</code> is set in{" "}
              <code className="font-mono-num rounded bg-slate-800 px-1.5 py-0.5 text-xs text-cyan-300">backend/.env</code>,{" "}
              explanations are generated by Gemini from pre-computed ML outputs only. If the key is missing,
              fails, or times out after 8 seconds, CheckKar automatically returns a deterministic
              template explanation built from the top ML features and marks the badge as <strong>Template</strong>.
            </p>
          </div>
        </div>
      </div>

      {/* Sign out & Account Deletion */}
      <div className="glass-card flex items-center justify-between p-6">
        <div>
          <h2 className="text-base font-semibold">Session</h2>
          <p className="text-xs text-slate-500">Revoke your refresh token and clear httpOnly authentication cookies.</p>
        </div>
        <button
          onClick={logout}
          className="btn-secondary border-rose-500/40 text-rose-500 hover:bg-rose-500/10"
        >
          <LogOut className="h-4 w-4" /> Logout
        </button>
      </div>

      <div className="glass-card border-rose-500/30 p-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-rose-500">Account &amp; Data Deletion</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Permanently erase your user account and all URL scans, login logs, network analyses, incidents, reports, and feedback.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setDeleteAccountOpen(true)}
          className="btn-secondary shrink-0 border-rose-500/50 bg-rose-500/10 text-rose-500 hover:bg-rose-500/20"
        >
          <Trash2 className="h-4 w-4" /> Delete my account and data
        </button>
      </div>

      {deleteAccountOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="glass-card max-w-md border-rose-500/50 p-6">
            <h3 className="text-base font-bold text-rose-500">Delete Account &amp; All Data</h3>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
              This action is irreversible. Your account, authentication tokens, scan history, correlated incidents,
              generated PDF report records, and feedback will be permanently erased.
            </p>
            <div className="mt-5 flex justify-end gap-2.5">
              <button type="button" onClick={() => setDeleteAccountOpen(false)} className="btn-secondary">
                Cancel
              </button>
              <button
                type="button"
                onClick={handleDeleteAccount}
                disabled={deletingAccount}
                className="btn-primary bg-rose-600 text-white hover:bg-rose-500"
              >
                {deletingAccount ? "Deleting..." : "Confirm Permanent Delete"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirmation Dialog */}
      {confirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="glass-card max-w-md border-rose-500/40 p-6">
            <h3 className="text-base font-bold text-rose-500">Confirm Data Reset</h3>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
              This will permanently delete all URL scans, login checks, network analyses, correlated
              incidents, and generated reports. Your analyst user account will remain intact.
            </p>
            <div className="mt-5 flex justify-end gap-2.5">
              <button onClick={() => setConfirmOpen(false)} className="btn-secondary">
                Cancel
              </button>
              <button
                onClick={handleReset}
                disabled={resetting}
                className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-500"
              >
                {resetting ? "Clearing..." : "Yes, Reset All Data"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
