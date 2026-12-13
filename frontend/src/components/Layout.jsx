import React, { useState } from "react";
import { NavLink, Link, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  FileText,
  GitBranch,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Moon,
  Network,
  Settings,
  Shield,
  Sun,
  UserCheck,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/url-scanner", label: "URL Scanner", icon: Link2 },
  { to: "/network-analyzer", label: "Network Analyzer", icon: Network },
  { to: "/login-monitor", label: "Login Monitor", icon: UserCheck },
  { to: "/threat-intelligence", label: "Threat Intel", icon: GitBranch },
  { to: "/reports", label: "Incident Reports", icon: FileText },
  { to: "/models", label: "Model Metrics", icon: BarChart3 },
  { to: "/settings", label: "Settings", icon: Settings },
];

const PAGE_TITLES = {
  "/": "Security Operations Dashboard",
  "/dashboard": "Security Operations Dashboard",
  "/url-scanner": "Phishing URL Scanner",
  "/network-analyzer": "Network Log Analyzer",
  "/login-monitor": "Login Activity Monitor",
  "/threat-intelligence": "Threat Intelligence & Correlation",
  "/reports": "Incident Reports & PDF Export",
  "/models": "ML Model Performance",
  "/settings": "Platform Settings & Demo Controls",
};

export default function Layout() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  const pageTitle = PAGE_TITLES[location.pathname] || "CheckKar";

  const SidebarContent = ({ isMobile = false }) => (
    <div className="flex h-full flex-col justify-between">
      <div>
        <div className="flex h-16 items-center justify-between border-b border-slate-200 px-4 dark:border-slate-800/90">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-400 shadow-glow-sm">
              <Shield className="h-5 w-5" />
            </div>
            {(!collapsed || isMobile) && (
              <div className="truncate">
                <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white">
                  Check<span className="text-cyan-500">Kar</span>
                </div>
                <div className="truncate text-[10px] font-medium tracking-wide text-slate-500 dark:text-slate-400">
                  Check any link before you click
                </div>
              </div>
            )}
          </div>
          {isMobile ? (
            <button
              onClick={() => setMobileOpen(false)}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800"
            >
              <X className="h-5 w-5" />
            </button>
          ) : (
            <button
              onClick={() => setCollapsed((c) => !c)}
              className="hidden rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 lg:block"
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
            </button>
          )}
        </div>

        <nav className="space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `group flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-150 ${
                    isActive
                      ? "border border-cyan-500/35 bg-cyan-500/15 text-cyan-700 shadow-glow-sm dark:text-cyan-300"
                      : "border border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100"
                  }`
                }
                title={collapsed && !isMobile ? item.label : undefined}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>
      </div>

      <div className="border-t border-slate-200 p-3 dark:border-slate-800/90">
        <div
          className={`flex items-center gap-2 rounded-lg bg-slate-100/80 px-3 py-2 text-xs dark:bg-slate-900/80 ${
            collapsed && !isMobile ? "justify-center" : ""
          }`}
        >
          <Activity className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
          {(!collapsed || isMobile) && (
            <span className="truncate text-slate-500 dark:text-slate-400">ML Engines Online</span>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-slate-50 dark:bg-[#050914] cyber-grid-bg">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden shrink-0 border-r border-slate-200 bg-white/95 backdrop-blur-md dark:border-slate-800/90 dark:bg-[#080f1e]/95 lg:block transition-all duration-200 ${
          collapsed ? "w-[74px]" : "w-64"
        }`}
      >
        <div className="sticky top-0 h-screen">
          <SidebarContent />
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-50 w-64 border-r border-slate-800 bg-[#080f1e]">
            <SidebarContent isMobile />
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col overflow-x-hidden">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-200 bg-white/85 px-4 backdrop-blur-md dark:border-slate-800/90 dark:bg-[#080f1e]/85 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="rounded-lg p-2 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div>
              <h1 className="text-base font-semibold text-slate-900 dark:text-white sm:text-lg">
                {pageTitle}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={toggleTheme}
              className="rounded-lg border border-slate-200 p-2 text-slate-600 hover:bg-slate-100 dark:border-slate-700/80 dark:text-slate-300 dark:hover:bg-slate-800"
              title="Toggle light/dark mode"
            >
              {theme === "dark" ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
            </button>

            <div className="relative">
              <button
                onClick={() => setMenuOpen((o) => !o)}
                className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-sm font-medium hover:border-cyan-500/40 dark:border-slate-700/80 dark:bg-slate-900/90"
              >
                <span className="flex h-6 w-6 items-center justify-center rounded-full bg-cyan-500/20 text-xs font-bold uppercase text-cyan-500">
                  {user?.username?.[0] || "A"}
                </span>
                <span className="hidden max-w-[120px] truncate sm:inline">{user?.username || "Analyst"}</span>
              </button>

              {menuOpen && (
                <div
                  className="absolute right-0 mt-2 w-52 rounded-xl border border-slate-200 bg-white p-2 shadow-xl dark:border-slate-700 dark:bg-[#0b1222]"
                  onMouseLeave={() => setMenuOpen(false)}
                >
                  <div className="border-b border-slate-200 px-3 py-2 text-xs dark:border-slate-800">
                    <div className="font-semibold text-slate-900 dark:text-white">{user?.username}</div>
                    <div className="truncate text-slate-500">{user?.email}</div>
                  </div>
                  <button
                    onClick={() => {
                      setMenuOpen(false);
                      logout();
                    }}
                    className="mt-1 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-rose-500 hover:bg-rose-500/10"
                  >
                    <LogOut className="h-4 w-4" />
                    Sign out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6">
          <Outlet />
        </main>

        <footer className="border-t border-slate-200 bg-white/70 px-4 py-3 text-xs text-slate-500 dark:border-slate-800/90 dark:bg-[#080f1e]/80 dark:text-slate-400 sm:px-6">
          <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-2 sm:flex-row">
            <span>CheckKar is a beta educational tool. Results are predictions, not guarantees.</span>
            <nav className="flex items-center gap-4">
              <Link to="/privacy" className="hover:text-cyan-500">Privacy</Link>
              <Link to="/terms" className="hover:text-cyan-500">Terms</Link>
              <Link to="/contact" className="hover:text-cyan-500">Contact</Link>
            </nav>
          </div>
        </footer>
      </div>
    </div>
  );
}
