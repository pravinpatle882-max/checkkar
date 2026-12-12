# CyberShield AI — Production Deployment Guide (Render + Vercel + Docker)

This guide covers deploying **CyberShield AI** in production with **PostgreSQL**, **Redis** (optional but recommended for multi-worker rate limiting), **Render** (backend), and **Vercel** (frontend).

> **Why Same-Site Routing Is Required:** Authentication uses `httpOnly; Secure; SameSite=Lax` cookies (`cybershield_access`, `cybershield_refresh`) paired with double-submit `X-CSRF-Token`. Browsers do **not** attach `SameSite=Lax` cookies on cross-site XHR/`fetch` calls (`vercel.app` -> `onrender.com`). Therefore `frontend/vercel.json` (and `frontend/nginx.conf` in Docker) **rewrites `/api/*`, `/health`, and `/metrics/*` under the frontend origin** so all traffic is strictly same-origin.

---

## 1. Docker Compose Quick Start (All-in-One Production Stack)

From `cybershield-ai/`:

```bash
export JWT_SECRET_KEY="$(openssl rand -hex 32)"
export CSRF_SECRET_KEY="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 20)"
export COOKIE_SECURE=true           # Use false only if testing plain http://localhost without TLS
export ALLOWED_ORIGINS="https://your-domain.com"
export FRONTEND_URL="https://your-domain.com"
docker compose up -d --build
```

Services started:
- `postgres` (`postgres:16-alpine`, persistent named volume `postgres_data`)
- `redis` (`redis:7-alpine` for Shared SlowAPI rate limiting)
- `backend` (`./backend/Dockerfile`, non-root user `cybershield`, runs `alembic upgrade head` automatically on startup)
- `frontend` (`./frontend/Dockerfile`, Nginx serving React static build + proxying `/api`, `/health`, `/metrics`)

---

## 2. Backend Deployment on Render

### Step A — Create Render PostgreSQL Database
1. In the Render Dashboard, click **New + -> PostgreSQL**.
2. Name it `cybershield-db`, choose your region and plan, and click **Create Database**.
3. Copy the **Internal Database URL** (`postgresql://...`). Notice CyberShield AI automatically normalizes `postgres://` to `postgresql://`.

### Step B — Create Optional Render Redis (Recommended for Rate Limiting)
1. Click **New + -> Key Value (Redis)**.
2. Copy the **Internal Redis URL** (`redis://...`). If omitted, `slowapi` falls back to per-worker in-memory counters.

### Step C — Create Render Web Service (Backend)
1. Click **New + -> Web Service** and connect your GitHub repo.
2. Configure:
   - **Root Directory:** `cybershield-ai/backend`
   - **Runtime:** `Docker` (uses `backend/Dockerfile`) — *or* Python 3.11 with Build Command `pip install -r requirements.txt` and Start Command `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers`.
   - **Health Check Path:** `/health`
3. Set all required Environment Variables (see Section 4).
   - If you do not yet have SMTP credentials for email verification, set `ADMIN_APPROVAL_MODE=on` (invite-only beta).
   - Otherwise set `EMAIL_BACKEND=smtp` along with `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM`.
4. Note your Render backend hostname (e.g., `https://cybershield-backend.onrender.com`).

---

## 3. Frontend Deployment on Vercel

1. Before deploying, edit `cybershield-ai/frontend/vercel.json` and replace `https://cybershield-backend.onrender.com` with your actual Render backend URL in all three proxy rewrite rules (`/api/:path*`, `/health`, `/metrics/:path*`).
2. In the Vercel Dashboard, click **Add New... -> Project** and import your repo.
3. Configure Build Settings:
   - **Root Directory:** `cybershield-ai/frontend`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
4. Environment Variables on Vercel:
   - Leave `VITE_API_URL` **unset / empty** so browser requests stay relative (`/api/...`) and flow through `vercel.json` same-origin rewrites.
5. Copy your production Vercel URL (e.g., `https://cybershield-ui.vercel.app`) and set BOTH on Render backend:
   - `ALLOWED_ORIGINS=https://cybershield-ui.vercel.app`
   - `FRONTEND_URL=https://cybershield-ui.vercel.app`
   - Set `TRUSTED_PROXY_IPS=0.0.0.0/0` **only if all traffic enters strictly through Render/Vercel edge proxies and direct origin port bypass is blocked**, or list your load-balancer CIDR ranges.

---

## 4. Environment Variables Reference

*(Names and purpose only — generate strong random values for secrets.)*

| Variable | Required in Prod | Purpose |
|---|---|---|
| `ENVIRONMENT` | Yes (`production`) | Disables `/docs`, `/redoc`, `/openapi.json`, and `/api/demo/*`; activates strict startup validation & Alembic auto-upgrade |
| `JWT_SECRET_KEY` | Yes | 32+ char secret signing short-lived `HS256` access JWTs |
| `CSRF_SECRET_KEY` | Yes | 32+ char secret HMAC-signing double-submit `cybershield_csrf` tokens |
| `APP_SECRET_KEY` | Optional | Legacy fallback key in development |
| `DATABASE_URL` | Yes | PostgreSQL connection URI (`postgresql://...`); SQLite is rejected in production |
| `ALLOWED_ORIGINS` | Yes | Comma-separated explicit frontend origin(s), no wildcards (`*`) |
| `FRONTEND_URL` | Yes | Canonical frontend base URL used in verification and reset links |
| `COOKIE_SECURE` | Yes (`true`) | Marks cookies `Secure` (`true` for HTTPS; set `false` only for plain-HTTP local Docker testing) |
| `ADMIN_APPROVAL_MODE` | Optional (`off`/`on`) | When `on`, new registrations stay `is_active=false` until approved by an admin (`PATCH /api/admin/users/{id}/approve`) |
| `EMAIL_BACKEND` | Conditional (`smtp`) | `smtp` in production unless `ADMIN_APPROVAL_MODE=on`; `console` in development |
| `SMTP_HOST` | When `smtp` active | SMTP server hostname (e.g., SendGrid/SES/Mailgun) |
| `SMTP_PORT` | When `smtp` active | SMTP TLS port (typically `587`) |
| `SMTP_USER` | When `smtp` active | SMTP authentication username |
| `SMTP_PASSWORD` | When `smtp` active | SMTP authentication password |
| `SMTP_FROM` | When `smtp` active | Verified sender email address |
| `REDIS_URL` | Recommended | Redis URI for distributed `slowapi` rate limits (`memory://` fallback if empty) |
| `TRUSTED_PROXY_IPS` | Recommended | Comma-separated proxy IPs/CIDRs permitted to supply `X-Forwarded-For` |
| `MODEL_VERSION_PHISHING` | Optional | Active version string (`phishing_rf_v<version>.joblib`) |
| `MODEL_VERSION_LOGIN` | Optional | Active version string (`login_iforest_v<version>.joblib`) |
| `MODEL_VERSION_NETWORK` | Optional | Active version string (`network_model_v<version>.joblib`) |
| `SENTRY_DSN` | Optional | Sentry DSN for sanitized error monitoring (PII & cookies scrubbed) |
| `SENTRY_TRACES_SAMPLE_RATE` | Optional | Sentry performance trace ratio (default `0.1`) |
| `GEMINI_API_KEY` | Optional | Google Gemini API key for AI incident explanations (falls back cleanly to templates) |
| `GEMINI_MODEL` | Optional | Gemini model name (`gemini-2.0-flash`) |
| `EXTERNAL_LOOKUPS` | Optional (`off`/`on`) | Enables live RDAP + Safe Browsing checks with 2s timeout |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | Google Safe Browsing v4 lookup key |
| `VITE_API_URL` | Empty in Prod | Leave empty on Vercel/Docker so frontend uses same-origin `/api` proxy rewrites |

---

## 5. Production Pre-Launch Checklist

- [ ] `ENVIRONMENT=production` verified and startup fails if secrets/DB/origins/SMTP are unset.
- [ ] `JWT_SECRET_KEY` and `CSRF_SECRET_KEY` generated cleanly with >= 32 random bytes (`openssl rand -hex 32`).
- [ ] Managed PostgreSQL provisioned and `alembic upgrade head` verified.
- [ ] `frontend/vercel.json` points `/api/:path*`, `/health`, and `/metrics/:path*` to the exact Render backend URL.
- [ ] Initial admin account seeded directly in DB (`role='admin', is_active=true, email_verified=true`) before opening invite-only beta (`ADMIN_APPROVAL_MODE=on`).
- [ ] Confirm `GET /health` returns `"status": "healthy"`, `"database_connected": true`, and active `"model_versions"`.
- [ ] Confirm `GET /docs`, `GET /openapi.json`, and `POST /api/demo/seed` all return `404`.
- [ ] Register -> Log in -> Refresh browser tab and verify session persists via `httpOnly` cookie + `POST /api/auth/refresh`.

---

## 6. Rollback Procedure

1. **Application Code Rollback:**
   - **Render:** Open service -> **Events / Deploys** -> select the previous healthy deploy -> click **Rollback to this deploy**.
   - **Vercel:** Open project -> **Deployments** -> choose the previous stable deployment -> **Promote to Production**.
2. **ML Model Version Rollback (Zero Code Change):**
   - Revert `MODEL_VERSION_PHISHING`, `MODEL_VERSION_LOGIN`, or `MODEL_VERSION_NETWORK` in Render environment variables to the prior artifact version and restart.
3. **Database Schema Rollback:**
   - Before deploying breaking migrations, snapshot Render PostgreSQL.
   - If a schema migration must be undone, run from `cybershield-ai/backend`:
     ```bash
     alembic downgrade -1
     ```
   - Verify health via `GET /health` (`"database_connected": true`).
