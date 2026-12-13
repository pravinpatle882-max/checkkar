import React, { useEffect, useState } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import { Activity, AlertCircle, CheckCircle2, KeyRound, Lock, Mail, Shield, Terminal, User } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";

export default function AuthPage({ initialMode = "login" }) {
  const { isAuthenticated, login, register } = useAuth();
  const toast = useToast();
  const [searchParams] = useSearchParams();

  const [mode, setMode] = useState(initialMode);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [usernameOrEmail, setUsernameOrEmail] = useState("");
  const [password, setPassword] = useState("");
  const [tokenInput, setTokenInput] = useState(searchParams.get("token") || "");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [infoMsg, setInfoMsg] = useState("");

  useEffect(() => {
    const qTok = searchParams.get("token") || "";
    if (qTok) setTokenInput(qTok);
    if (initialMode === "verify" && qTok) {
      api
        .verifyEmail(qTok)
        .then(() => setInfoMsg("Email verified! You can now sign in."))
        .catch((err) => setError(err.message || "Verification link invalid or expired."));
    }
  }, [initialMode, searchParams]);

  if (isAuthenticated && (mode === "login" || mode === "register")) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setInfoMsg("");

    if (mode === "register") {
      if (username.trim().length < 3) {
        setError("Username must be at least 3 characters.");
        return;
      }
      if (!email.includes("@")) {
        setError("Please enter a valid email address.");
        return;
      }
      if (password.length < 10) {
        setError("Password must be at least 10 characters.");
        return;
      }
    } else if (mode === "login") {
      if (usernameOrEmail.trim().length < 3 || !password) {
        setError("Enter your username/email and password.");
        return;
      }
    } else if (mode === "reset" && password.length < 10) {
      setError("New password must be at least 10 characters.");
      return;
    }

    setSubmitting(true);
    try {
      if (mode === "register") {
        await register(username.trim(), email.trim(), password);
        toast.success("Account created. Check email logs for verification link.");
      } else if (mode === "login") {
        await login(usernameOrEmail.trim(), password);
        toast.success("Welcome back to CheckKar.");
      } else if (mode === "forgot") {
        const res = await api.forgotPassword(email.trim());
        setInfoMsg(res.message || "If an account matches, a reset link has been sent.");
      } else if (mode === "reset") {
        await api.resetPassword(tokenInput.trim(), password);
        setInfoMsg("Password updated. Sign in with your new password.");
        setMode("login");
        setPassword("");
      } else if (mode === "verify") {
        await api.verifyEmail(tokenInput.trim());
        setInfoMsg("Email verified successfully.");
      }
    } catch (err) {
      setError(err.message || "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen bg-[#050914] text-slate-100 cyber-grid-bg">
      {/* Left Animated Cyber Visual */}
      <div className="relative hidden w-1/2 flex-col justify-between overflow-hidden border-r border-cyan-500/20 bg-gradient-to-br from-[#070f23] via-[#050914] to-[#08162d] p-12 lg:flex">
        <div className="pointer-events-none absolute -left-24 -top-24 h-96 w-96 rounded-full bg-cyan-500/15 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 right-0 h-96 w-96 rounded-full bg-indigo-500/15 blur-3xl" />

        <div className="relative z-10 flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-400/40 bg-cyan-500/15 text-cyan-400 shadow-glow">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <div className="text-xl font-bold tracking-tight">
              Check<span className="text-cyan-400">Kar</span>
            </div>
            <div className="text-xs tracking-wide text-cyan-300/80">
              Check any link before you click
            </div>
          </div>
        </div>

        <div className="relative z-10 space-y-6">
          <div className="glass-card border-cyan-500/30 p-6">
            <div className="mb-3 flex items-center justify-between text-xs font-mono-num text-cyan-300">
              <span className="flex items-center gap-2">
                <Terminal className="h-4 w-4" /> LIVE TELEMETRY PIPELINE
              </span>
              <span className="inline-flex items-center gap-1.5 text-emerald-400">
                <span className="h-2 w-2 animate-ping rounded-full bg-emerald-400" />
                ACTIVE
              </span>
            </div>
            <div className="space-y-2.5 font-mono-num text-xs text-slate-300">
              <div className="flex items-center justify-between rounded bg-slate-900/80 px-3 py-2">
                <span>Layer 1 • Phishing URL RF</span>
                <span className="text-cyan-400">17 static features</span>
              </div>
              <div className="flex items-center justify-between rounded bg-slate-900/80 px-3 py-2">
                <span>Layer 2 • Login Isolation Forest</span>
                <span className="text-amber-400">Anomaly + Rules</span>
              </div>
              <div className="flex items-center justify-between rounded bg-slate-900/80 px-3 py-2">
                <span>Layer 3 • Network Flow RF</span>
                <span className="text-rose-400">Port Scan / Exfil</span>
              </div>
            </div>
            <div className="relative mt-4 h-1 overflow-hidden rounded-full bg-slate-800">
              <div className="animate-scan-beam h-full w-1/3 rounded-full bg-gradient-to-r from-transparent via-cyan-400 to-transparent" />
            </div>
          </div>

          <p className="max-w-md text-sm leading-relaxed text-slate-400">
            Explainable ML threat detection across URLs, authentication events, and network packet logs—unified
            by real-time multi-layer correlation and automated incident reporting.
          </p>
        </div>

        <div className="relative z-10 flex items-center gap-2 text-xs text-slate-500">
          <Activity className="h-4 w-4 text-cyan-500" />
          <span>CheckKar Beta • checkkar.in • Free Educational Threat Scanner</span>
        </div>
      </div>

      {/* Right Auth Form */}
      <div className="flex w-full items-center justify-center p-6 lg:w-1/2">
        <div className="glass-card w-full max-w-md border-cyan-500/25 p-8">
          <div className="mb-6 flex items-center gap-2.5 lg:hidden">
            <Shield className="h-6 w-6 text-cyan-400" />
            <span className="text-lg font-bold">Check<span className="text-cyan-400">Kar</span></span>
          </div>

          <div className="mb-6 flex rounded-lg border border-slate-800 bg-[#070d1b] p-1">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError("");
              }}
              className={`flex-1 rounded-md py-2 text-sm font-medium transition ${
                mode === "login" ? "bg-cyan-500 text-slate-950 font-semibold" : "text-slate-400 hover:text-white"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("register");
                setError("");
              }}
              className={`flex-1 rounded-md py-2 text-sm font-medium transition ${
                mode === "register" ? "bg-cyan-500 text-slate-950 font-semibold" : "text-slate-400 hover:text-white"
              }`}
            >
              Create Account
            </button>
          </div>

          <h2 className="text-xl font-bold text-white">
            {mode === "login" ? "Analyst Sign In" : "Register SOC Analyst"}
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            {mode === "login"
              ? "Authenticate to access threat scanners and correlated intelligence."
              : "Create your analyst credentials to get started."}
          </p>

          {error && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {infoMsg && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{infoMsg}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {mode === "register" ? (
              <>
                <div>
                  <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                    Username
                  </label>
                  <div className="relative">
                    <User className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                    <input
                      type="text"
                      className="cyber-input pl-10"
                      placeholder="e.g. analyst1"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      required
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                    Email
                  </label>
                  <div className="relative">
                    <Mail className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                    <input
                      type="email"
                      className="cyber-input pl-10"
                      placeholder="you@example.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                    />
                  </div>
                </div>
              </>
            ) : mode === "forgot" ? (
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  Account Email
                </label>
                <div className="relative">
                  <Mail className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                  <input
                    type="email"
                    className="cyber-input pl-10"
                    placeholder="you@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                </div>
              </div>
            ) : mode === "verify" || mode === "reset" ? (
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  One-Time Token
                </label>
                <div className="relative">
                  <KeyRound className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                  <input
                    type="text"
                    className="cyber-input pl-10 font-mono-num"
                    placeholder="Paste verification or reset token"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    required
                  />
                </div>
              </div>
            ) : (
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  Username or Email
                </label>
                <div className="relative">
                  <User className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                  <input
                    type="text"
                    className="cyber-input pl-10"
                    placeholder="analyst1 or you@example.com"
                    value={usernameOrEmail}
                    onChange={(e) => setUsernameOrEmail(e.target.value)}
                    required
                  />
                </div>
              </div>
            )}

            {(mode === "login" || mode === "register" || mode === "reset") && (
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  {mode === "reset" ? "New Password" : "Password"}
                </label>
                <div className="relative">
                  <Lock className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                  <input
                    type="password"
                    className="cyber-input pl-10"
                    placeholder={mode === "login" ? "Enter your password" : "Minimum 10 characters"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                  />
                </div>
              </div>
            )}

            <button type="submit" disabled={submitting} className="btn-primary w-full py-2.5">
              {submitting
                ? "Processing..."
                : mode === "login"
                  ? "Sign In to Console"
                  : mode === "register"
                    ? "Create Account"
                    : mode === "forgot"
                      ? "Send Password Reset Link"
                      : mode === "reset"
                        ? "Reset Password"
                        : "Verify Email"}
            </button>

            <div className="flex flex-wrap justify-between gap-2 pt-1 text-xs text-slate-400">
              {mode === "login" && (
                <>
                  <button type="button" onClick={() => { setMode("forgot"); setError(""); setInfoMsg(""); }} className="hover:text-cyan-400">
                    Forgot password?
                  </button>
                  <button type="button" onClick={() => { setMode("verify"); setError(""); setInfoMsg(""); }} className="hover:text-cyan-400">
                    Verify email token
                  </button>
                </>
              )}
              {mode !== "login" && (
                <button type="button" onClick={() => { setMode("login"); setError(""); setInfoMsg(""); }} className="hover:text-cyan-400">
                  Back to Sign In
                </button>
              )}
            </div>
          </form>

          <div className="mt-6 border-t border-slate-800/80 pt-4 text-center text-[11px] text-slate-400">
            <p>CheckKar is a beta educational tool. Results are predictions, not guarantees.</p>
            <div className="mt-1.5 flex justify-center gap-4">
              <Link to="/privacy" className="hover:text-cyan-400">Privacy</Link>
              <Link to="/terms" className="hover:text-cyan-400">Terms</Link>
              <Link to="/contact" className="hover:text-cyan-400">Contact</Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
