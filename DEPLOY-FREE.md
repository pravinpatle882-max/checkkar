# CheckKar — 100% Free Public Beta Deployment Guide (`checkkar.in`)

This guide deploys **CheckKar** (*"Check any link before you click"*) with **$0/month** infrastructure:
- **PostgreSQL Database:** Neon or Supabase Free tier (`DATABASE_URL` with SSL required)
- **Backend API:** Render Free Web Service (`render.yaml`, in-memory rate limit fallback, Alembic auto-migration)
- **Frontend Web App:** Vercel Free tier (`frontend/vercel.json` same-origin rewrites so `SameSite=Lax` cookies work)

---

## 1. Create a Free External PostgreSQL Database (Neon or Supabase)

### Option A — Neon (Recommended, fast cold-connect)
1. Sign up at https://neon.tech -> create a project named `checkkar-db`.
2. Copy the **Connection String** (make sure it ends with `?sslmode=require`, e.g. `postgresql://user:pass@ep-xxx.aws.neon.tech/neondb?sslmode=require`).

### Option B — Supabase
1. Create a project at https://supabase.com -> **Project Settings -> Database**.
2. Copy the **Connection String (URI / Session pooler)** for IPv4 compatibility (`postgresql://postgres.<ref>:<password>@aws-0-...pooler.supabase.com:5432/postgres`). CheckKar automatically normalizes `postgres://` and requires SSL for external hosts.

---

## 2. Deploy the Backend on Render (FREE Web Service)

1. Push branch `checkkar-live` to GitHub.
2. In Render (https://dashboard.render.com): click **New + -> Web Service** (or **New + -> Blueprint** using `render.yaml`), choose your repo and branch `checkkar-live`.
3. Configure service settings:
   - **Name:** `checkkar-backend`
   - **Root Directory:** `backend`
   - **Runtime:** `Docker` (`backend/Dockerfile`)
   - **Instance Type:** `Free`
   - **Health Check Path:** `/health` (lightweight endpoint; runs zero ML inference)
4. Add **Environment Variables** (keep `ALLOWED_ORIGINS` and `FRONTEND_URL` as temporary HTTPS placeholder until Step 3 gives you your Vercel domain).
5. Wait until Render shows **Live**, then copy your Render hostname (for example `checkkar-backend.onrender.com` — **without** `https://`).

---

## 3. Deploy the Frontend on Vercel (FREE)

1. Edit `frontend/vercel.json` and replace `BACKEND_URL` in all rewrite destinations with your Render hostname (e.g. `checkkar-backend.onrender.com`), commit, and push to `checkkar-live`.
2. In Vercel (https://vercel.com): **Add New -> Project** -> import your repo (`checkkar-live` branch):
   - **Root Directory:** `frontend`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
   - **Node.js Version:** `22.x` (matches Vite 8 requirement `>=22.12.0` / `^20.19.0`)
   - **Environment Variables:** leave `VITE_API_URL` **empty/unset** so the browser sends relative `/api/*` requests through `vercel.json` (preserving `SameSite=Lax` cookies).
3. Click **Deploy** and copy your live Vercel URL (e.g. `https://checkkar-beta.vercel.app` or later `https://checkkar.in`).

---

## 4. Connect Render CORS + Create First Admin + Approve a Beta User

1. In Render **Environment Variables**, set:
   - `ALLOWED_ORIGINS` = `https://your-vercel-domain.vercel.app` *(exact origin, no trailing slash, no `*`)*
   - `FRONTEND_URL` = `https://your-vercel-domain.vercel.app`
   - `ADMIN_BOOTSTRAP_EMAIL` = your personal admin email
   - `ADMIN_BOOTSTRAP_PASSWORD` = strong 10+ char password
2. Wait for Render to redeploy automatically. Once **Live**:
   - CheckKar creates your admin account **once** at startup and ignores `ADMIN_BOOTSTRAP_*` on subsequent restarts.
   - Sign in on `https://your-vercel-domain.vercel.app/login` with your admin email & password.
3. Have a test user visit `/register` (with `ADMIN_APPROVAL_MODE=on`, their account starts inactive without needing SMTP):
   - Fetch pending users: `GET /api/admin/users/pending`
   - Approve them: `PATCH /api/admin/users/{user_id}/approve` (with `X-CSRF-Token`)
   - Have them log in and verify `GET /dashboard` persists across browser refresh.
4. Run live verification checks:
   - `https://your-vercel-domain.vercel.app/` loads instantly (static landing page).
   - `https://your-vercel-domain.vercel.app/health` returns `200` with `"environment": "production"`, `"database_connected": true`, and active `"model_versions"`.
   - `https://your-vercel-domain.vercel.app/docs` and `POST /api/demo/seed` both return `404`.
   - Settings -> **"Delete my account and data"** cleanly removes a test user (`DELETE /api/auth/me`).

---

## 5. Environment Variables Reference

*(Names and purpose only — never commit real secrets to git.)*

| Variable | Value in Free Beta | Purpose |
|---|---|---|
| `APP_NAME` | `CheckKar` | Public app brand shown in email subjects and branding |
| `ENVIRONMENT` | `production` | Enables prod startup checks, Alembic auto-upgrade, disables `/docs` and `/api/demo/*` |
| `DATABASE_URL` | Neon / Supabase URI | External PostgreSQL URI (normalized from `postgres://`, SSL enforced) |
| `JWT_SECRET_KEY` | 32+ random chars | Signs 15-minute `httpOnly` access JWT cookies |
| `CSRF_SECRET_KEY` | 32+ random chars | HMAC-signs `cybershield_csrf` double-submit tokens |
| `ALLOWED_ORIGINS` | Exact Vercel URL | Comma-separated CORS origin allowlist (wildcards rejected) |
| `FRONTEND_URL` | Exact Vercel URL | Frontend origin used in verification/reset link formatting |
| `COOKIE_SECURE` | `true` | Requires HTTPS for auth/CSRF cookies |
| `ADMIN_APPROVAL_MODE` | `on` | New registrations require admin activation (bypasses blocked Render Free SMTP ports) |
| `EMAIL_BACKEND` | `console` | Safe non-SMTP logger when `ADMIN_APPROVAL_MODE=on` |
| `ADMIN_BOOTSTRAP_EMAIL` | Admin email | One-time first admin email created at startup if no admin exists |
| `ADMIN_BOOTSTRAP_PASSWORD` | Strong 10+ password | One-time initial admin password (ignored once an admin exists) |
| `RETENTION_DAYS` | `90` | Retention window for `POST /api/admin/users/cleanup-retention` |
| `EXTERNAL_LOOKUPS` | `off` | Disables outbound RDAP/Safe Browsing latency unless explicitly needed |
| `GEMINI_API_KEY` | Optional key | Enables live Gemini explanations; falls back to template if unset |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional key | Optional registered-domain blocklist lookup |
| `SENTRY_DSN` | Optional DSN | Optional sanitized error monitoring |
| `MODEL_VERSION_PHISHING` | `2.1.0` | Active phishing model artifact version |
| `MODEL_VERSION_LOGIN` | `1.0.0` | Active login anomaly model artifact version |
| `MODEL_VERSION_NETWORK` | `1.0.0` | Active network log model artifact version |
| `VITE_API_URL` | *(empty on Vercel)* | Keeps frontend API calls relative so `vercel.json` proxy keeps cookies same-site |

---

## 6. Free Tier Limits & Operational Caveats

- **15-Minute Auto-Sleep (Cold Starts):** Render Free spins down after 15 minutes with no inbound traffic; the next request takes ~30–60s to boot. CheckKar's frontend shows a friendly **"Waking up the server, this can take up to a minute"** screen and retries `/health`, login, and scans up to 90s automatically.
- **750 Free Instance Hours / Month:** Render Free includes 750 compute hours/month per workspace (enough for one always-running service, shared if you deploy more services).
- **Uptime Pinger Caveat:** You *can* configure a free external pinger (e.g., UptimeRobot or cron-job.org) to call `GET https://your-vercel-domain.vercel.app/health` every 5 minutes to prevent cold sleeps during active beta testing—**however, keeping the service awake 24/7 consumes the entire 750 monthly free hours on a single web service**.
- **Ephemeral Filesystem:** Render Free wipes local disk on every restart or redeploy. Never rely on local files for persistence; all accounts, scans, reports, feedback, and RDAP caches live in your external PostgreSQL database (`DATABASE_URL`).
- **Limited 512 MB RAM:** Phishing model bundle compression reduced disk footprint from `85.67 MB` to `4.37 MB` and backend RSS memory from `343.77 MB` to `268.89 MB` on load. Avoid running training scripts inside the web dyno.
- **No Automatic Backups on Free DB Tiers & Manual Export:** Neon/Supabase free tiers provide minimal snapshot retention. Export a full logical backup anytime from a trusted machine with:
  ```bash
  pg_dump "$DATABASE_URL" --no-owner --no-acl -Fc -f checkkar_backup_$(date +%F).dump
  ```
- **Free Scheduled 90-Day Cleanup:** Set up a free cron job (cron-job.org or GitHub Actions schedule) to authenticate as admin and call `POST /api/admin/users/cleanup-retention` weekly.
