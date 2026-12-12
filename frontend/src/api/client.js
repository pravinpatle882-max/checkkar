/**
 * Centralized CyberShield AI HTTP client.
 * - Uses httpOnly Secure SameSite=Lax cookies (`credentials: "include"`) — zero JWTs in sessionStorage/localStorage
 * - Automatically attaches X-CSRF-Token from `cybershield_csrf` cookie on state-changing requests
 * - Automatically attempts single-flight token refresh via POST /api/auth/refresh on HTTP 401
 */

export const API_BASE_URL = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");

let onUnauthorizedCallback = null;
let refreshPromise = null;

export function setOnUnauthorized(cb) {
  onUnauthorizedCallback = cb;
}

export function getCsrfToken() {
  if (typeof document === "undefined") return "";
  const match = document.cookie
    .split("; ")
    .find((row) => row.startsWith("cybershield_csrf="));
  return match ? decodeURIComponent(match.split("=").slice(1).join("=")) : "";
}

function extractErrorMessage(data, fallbackStatus) {
  if (!data) return `Request failed (HTTP ${fallbackStatus})`;
  if (typeof data.detail === "string") return data.detail;
  if (Array.isArray(data.detail) && data.detail.length > 0) {
    return data.detail.map((err) => err.msg || JSON.stringify(err)).join("; ");
  }
  return `Request failed (HTTP ${fallbackStatus})`;
}

async function tryRefreshSession() {
  if (!refreshPromise) {
    const headers = {};
    const csrf = getCsrfToken();
    if (csrf) headers["X-CSRF-Token"] = csrf;
    refreshPromise = fetch(`${API_BASE_URL}/api/auth/refresh`, {
      method: "POST",
      credentials: "include",
      headers,
    })
      .then((res) => res.ok)
      .catch(() => false)
      .finally(() => {
        refreshPromise = null;
      });
  }
  return refreshPromise;
}

async function request(path, options = {}) {
  const {
    method = "GET",
    body,
    isFormData = false,
    skipAuthRedirect = false,
    _retried = false,
  } = options;
  const upperMethod = method.toUpperCase();
  const headers = {};

  if (!isFormData && body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers["X-CSRF-Token"] = csrf;
    }
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: upperMethod,
    credentials: "include",
    headers,
    body: isFormData ? body : body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (response.status === 401 && !skipAuthRedirect && !path.startsWith("/api/auth/")) {
    if (!_retried) {
      const refreshed = await tryRefreshSession();
      if (refreshed) {
        return request(path, { ...options, _retried: true });
      }
    }
    if (onUnauthorizedCallback) {
      onUnauthorizedCallback();
    } else if (typeof window !== "undefined" && window.location.pathname !== "/login") {
      window.location.href = "/login";
    }
    throw new Error("Session expired or unauthorized. Please log in again.");
  }

  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : null;

  if (!response.ok) {
    throw new Error(extractErrorMessage(data, response.status));
  }
  return data;
}

export async function downloadPdfBlob(path, filename) {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: "GET",
    credentials: "include",
  });

  if (response.status === 401) {
    if (onUnauthorizedCallback) onUnauthorizedCallback();
    throw new Error("Session expired. Please log in again.");
  }

  if (!response.ok) {
    let msg = `PDF download failed (HTTP ${response.status})`;
    try {
      const err = await response.json();
      msg = extractErrorMessage(err, response.status);
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg);
  }

  const blob = await response.blob();
  const blobUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = blobUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(blobUrl);
}

// ---------------------------------------------------------------------------
// Endpoint methods matching backend OpenAPI schema
// ---------------------------------------------------------------------------

export const api = {
  health: () => request("/health", { skipAuthRedirect: true }),

  // Auth (cookie-based access + refresh + email verification/reset)
  register: (payload) =>
    request("/api/auth/register", { method: "POST", body: payload, skipAuthRedirect: true }),
  login: (payload) =>
    request("/api/auth/login", { method: "POST", body: payload, skipAuthRedirect: true }),
  logout: () =>
    request("/api/auth/logout", { method: "POST", skipAuthRedirect: true }),
  refresh: () =>
    request("/api/auth/refresh", { method: "POST", skipAuthRedirect: true }),
  me: () => request("/api/auth/me", { skipAuthRedirect: true }),
  verifyEmail: (token) =>
    request("/api/auth/verify-email", { method: "POST", body: { token }, skipAuthRedirect: true }),
  resendVerification: (email) =>
    request("/api/auth/resend-verification", { method: "POST", body: { email }, skipAuthRedirect: true }),
  forgotPassword: (email) =>
    request("/api/auth/forgot-password", { method: "POST", body: { email }, skipAuthRedirect: true }),
  resetPassword: (token, newPassword) =>
    request("/api/auth/reset-password", {
      method: "POST",
      body: { token, new_password: newPassword },
      skipAuthRedirect: true,
    }),

  // Detection Layers
  scanUrl: (payload) => request("/api/url/scan", { method: "POST", body: payload }),
  analyzeLogin: (payload) => request("/api/login/analyze", { method: "POST", body: payload }),
  analyzeNetwork: (formData) =>
    request("/api/network/analyze", { method: "POST", body: formData, isFormData: true }),

  // History
  getUrlHistory: (page = 1, pageSize = 15) =>
    request(`/api/history/urls?page=${page}&page_size=${pageSize}`),
  getLoginHistory: (page = 1, pageSize = 15) =>
    request(`/api/history/logins?page=${page}&page_size=${pageSize}`),
  getNetworkHistory: (page = 1, pageSize = 15) =>
    request(`/api/history/network?page=${page}&page_size=${pageSize}`),

  // Dashboard & Alerts
  getDashboardSummary: () => request("/api/dashboard/summary"),
  getRecentAlerts: (limit = 15) => request(`/api/alerts/recent?limit=${limit}`),

  // Threat Intelligence & Correlation
  getIncidents: () => request("/api/incidents"),
  getIncident: (id) => request(`/api/incidents/${id}`),
  correlateIncidents: (windowMinutes) =>
    request(
      windowMinutes ? `/api/incidents/correlate?window_minutes=${windowMinutes}` : "/api/incidents/correlate",
      { method: "POST" }
    ),

  // AI Explanation & Feedback
  explain: (payload) => request("/api/explain", { method: "POST", body: payload }),
  submitFeedback: (payload) => request("/api/feedback", { method: "POST", body: payload }),

  // Reports
  generateReport: (incidentId) =>
    request("/api/reports/generate", { method: "POST", body: { incident_id: incidentId } }),
  getReports: () => request("/api/reports"),
  getReport: (id) => request(`/api/reports/${id}`),
  downloadReportPdf: (id) => downloadPdfBlob(`/api/reports/${id}/pdf`, `cybershield_report_${id}.pdf`),

  // Model Metrics
  getModelMetrics: () => request("/api/models/metrics"),

  // Demo Data (development only)
  seedDemo: () => request("/api/demo/seed", { method: "POST" }),
  resetDemo: () => request("/api/demo/reset", { method: "DELETE" }),
};
