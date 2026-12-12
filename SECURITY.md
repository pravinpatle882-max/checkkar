# Security Policy & Architecture

## Implemented Hardening Controls (Phase 2)

1. **Production Environment Gate (`ENVIRONMENT=production`):**
   - Disables `/api/demo/seed`, `/api/demo/reset`, `/docs`, `/redoc`, and `/openapi.json`.
   - Enforces verified email addresses before login (`403 Forbidden` until verified).
2. **Authentication, Cookies, Lockout & Recovery:**
   - **Password Policy:** Minimum 10 characters; rejects well-known weak/common passwords and username/email matches; bcrypt cost factor 12.
   - **Brute-Force Lockout:** Accounts lock for **15 minutes** after **5 failed login attempts** (`HTTP 423 Locked`).
   - **Cookie Sessions:** Short-lived **15-minute** access JWT (`cybershield_access`) and **7-day** rotating revocable refresh token (`cybershield_refresh`) stored strictly in **`httpOnly; Secure; SameSite=Lax`** cookies. Zero tokens are stored in `sessionStorage` or `localStorage`; frontend uses `credentials: "include"`.
   - **Double-Submit CSRF Protection:** Every state-changing `/api/*` request with an active cookie session requires `X-CSRF-Token` matching the `cybershield_csrf` cookie (`HTTP 403` on mismatch/omission).
   - **Email Verification & Password Reset:** Single-use SHA-256 hashed tokens (`auth_tokens`) dispatched through a pluggable email provider (`ConsoleEmailProvider` in development, `SMTPEmailProvider` in production). Password reset revokes all active refresh tokens.
3. **Rate Limiting (`slowapi`):**
   - `POST /api/auth/login`: `5/minute` per IP
   - `POST /api/auth/register`: `3/hour` per IP
   - Detection scan endpoints (`/api/url/scan`, `/api/login/analyze`, `/api/network/analyze`): `30/minute` per authenticated user
   - `POST /api/explain`: `10/minute` per authenticated user
4. **Strict Per-User Data Isolation:**
   - All telemetry (`url_scan_logs`, `login_analysis_logs`, `network_analysis_logs`), correlated incidents, generated reports/PDFs, dashboard metrics, recent alerts, AI explanations, and user feedback are filtered by `owner_user_id == current_user.id`. Guessing another user's record ID returns `404 Not Found`.
5. **Security Headers & Explicit CORS:**
   - Adds `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin` on all responses.
   - `ALLOWED_ORIGINS` is read from `.env` (comma-separated); wildcard (`*`) origins are rejected.
6. **CSV Upload Hardening:**
   - Enforces `.csv` extension, CSV MIME type (`415` on non-CSV), streaming `2 MB` size limit (`413`), UTF-8/null-byte validation, and `20,000`-row cap parsed strictly in memory (never written to disk).
7. **Gemini Prompt-Injection Guard:**
   - Telemetry fields are length-capped (`<= 256` chars), stripped of delimiters/control chars, wrapped in `<<<UNTRUSTED_TELEMETRY_DATA>>>` blocks with explicit ignore-instruction rules, and strictly schema-validated (falling back automatically to the deterministic template on invalid output).
8. **Structured Log Redaction:**
   - JSON logs pass through `SanitizingLogFilter`, redacting passwords, bearer/JWT tokens, API keys, and reducing URLs to registered domain only (stripping paths and query parameters).

---

## Known Scope Boundaries (What Is Not Covered)

- **HTTPS / TLS Termination:** Production deployments must sit behind a TLS-terminating reverse proxy (Nginx, Caddy, Cloudflare, or cloud load balancer) so `Secure` cookies and `Strict-Transport-Security` operate end-to-end over HTTPS.
- **Database Concurrency:** Default SQLite storage is suitable for single-node demos/small betas; multi-worker public deployment should migrate `DATABASE_URL` to PostgreSQL.
- **Email Delivery in Development:** `EMAIL_BACKEND=console` logs verification/reset links to stdout rather than delivering real mail; production requires configuring `EMAIL_BACKEND=smtp` and `SMTP_*` credentials.
- **Distributed Rate-Limit State & Upstream WAF:** `slowapi` uses in-memory storage per worker unless backed by Redis (`STORAGE_URI`), and does not replace L3/L4 DDoS or WAF protection.
- **Dynamic URL Execution:** URL scanning never fetches target pages or executes JavaScript, so DOM-only lures and redirect chains are outside detection scope.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Instead:
1. Email the maintainers directly with steps to reproduce, affected endpoints, and potential impact (or use GitHub Private Vulnerability Reporting if enabled on the repository).
2. Allow up to 72 hours for initial triage and do not test brute-force, denial-of-service, or unauthorized data access against shared/live instances beyond proof-of-concept on local setups.
