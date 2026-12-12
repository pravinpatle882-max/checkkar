/**
 * Centralized CyberShield AI HTTP client.
 * - Base URL comes from VITE_API_URL in .env
 * - JWT is stored in memory AND sessionStorage
 * - Automatically attaches Authorization: Bearer <token>
 * - Redirects to /login on HTTP 401 Unauthorized
 */

export const API_BASE_URL = (import.meta.env.VITE_API_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");

const TOKEN_KEY = "cybershield_jwt";
const USER_KEY = "cybershield_user";

let memoryToken = typeof window !== "undefined" ? sessionStorage.getItem(TOKEN_KEY) : null;
let onUnauthorizedCallback = null;

export function setOnUnauthorized(cb) {
  onUnauthorizedCallback = cb;
}

export function getToken() {
  if (!memoryToken && typeof window !== "undefined") {
    memoryToken = sessionStorage.getItem(TOKEN_KEY);
  }
  return memoryToken;
}

export function setAuthSession(token, user) {
  memoryToken = token;
  if (typeof window !== "undefined") {
    if (token) {
      sessionStorage.setItem(TOKEN_KEY, token);
    } else {
      sessionStorage.removeItem(TOKEN_KEY);
    }
    if (user) {
      sessionStorage.setItem(USER_KEY, JSON.stringify(user));
    } else {
      sessionStorage.removeItem(USER_KEY);
    }
  }
}

export function getStoredUser() {
  if (typeof window === "undefined") return null;
  const raw = sessionStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function clearAuthSession() {
  memoryToken = null;
  if (typeof window !== "undefined") {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
  }
}

function extractErrorMessage(data, fallbackStatus) {
  if (!data) return `Request failed (HTTP ${fallbackStatus})`;
  if (typeof data.detail === "string") return data.detail;
  if (Array.isArray(data.detail) && data.detail.length > 0) {
    return data.detail.map((err) => err.msg || JSON.stringify(err)).join("; ");
  }
  return `Request failed (HTTP ${fallbackStatus})`;
}

async function request(path, options = {}) {
  const { method = "GET", body, isFormData = false, skipAuthRedirect = false } = options;
  const headers = {};
  const token = getToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (!isFormData && body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers,
    body: isFormData ? body : body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (response.status === 401 && !skipAuthRedirect) {
    clearAuthSession();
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
  const token = getToken();
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: "GET",
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });

  if (response.status === 401) {
    clearAuthSession();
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

  // Auth
  register: (payload) =>
    request("/api/auth/register", { method: "POST", body: payload, skipAuthRedirect: true }),
  login: (payload) =>
    request("/api/auth/login", { method: "POST", body: payload, skipAuthRedirect: true }),
  me: () => request("/api/auth/me"),

  // Detection Layers
  scanUrl: (payload) => request("/api/url/scan", { method: "POST", body: payload }),
  submitFeedback: (payload) => request("/api/feedback", { method: "POST", body: payload }),
  submitFeedback: (payload) => request("/api/feedback", { method: "POST", body: payload }),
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

  // Demo Data
  seedDemo: () => request("/api/demo/seed", { method: "POST" }),
  resetDemo: () => request("/api/demo/reset", { method: "DELETE" }),
};
