# CheckKar — Admin Bootstrap, Invite-Only Beta & 90-Day Maintenance

## 1. Creating the First Admin (Environment Variable Bootstrap)

Free Render instances do not expose interactive SSH shells and block outbound SMTP ports (`25`/`465`/`587`). To bootstrap your first administrator cleanly:

1. In Render **Environment Variables**, set:
   - `ADMIN_BOOTSTRAP_EMAIL` = your admin email (e.g. `admin@checkkar.in`)
   - `ADMIN_BOOTSTRAP_PASSWORD` = a strong password (minimum 10 characters, non-common)
2. Start or restart the backend service.
   - During startup (`lifespan`), CheckKar checks if **any** user with `role = 'admin'` exists in `users`.
   - If no admin exists yet, it creates (or promotes) that email with `role='admin'`, `is_active=true`, and `email_verified=true`.
   - **Used once, then ignored:** on every future restart where an admin already exists, `ADMIN_BOOTSTRAP_*` is completely ignored. You can remove `ADMIN_BOOTSTRAP_PASSWORD` from Render env vars after confirming your first admin sign-in.

---

## 2. Managing Invite-Only Beta Users (`ADMIN_APPROVAL_MODE=on`)

When `ADMIN_APPROVAL_MODE=on`:
- New signups receive `201 Created` with `is_active: false` and cannot sign in until approved (`403 Account is inactive or awaiting admin approval`).
- **List pending accounts (authenticated as admin):**
  ```http
  GET /api/admin/users/pending
  ```
- **Approve a pending user:**
  ```http
  PATCH /api/admin/users/{user_id}/approve
  X-CSRF-Token: <csrf_cookie_value>
  ```
  *(Approving sets `is_active=true` and `email_verified=true` so the user can immediately sign in without email delivery.)*

---

## 3. Running the 90-Day Retention Cleanup (Free External Cron)

Call this admin-only endpoint daily or weekly (using an authenticated admin session/cookie or token):
```http
POST /api/admin/users/cleanup-retention
X-CSRF-Token: <csrf_cookie_value>
```
Deletes URL scans, login analyses, network CSV logs, correlated incidents, reports, feedback, expired tokens, and stale domain cache entries older than `RETENTION_DAYS` (default `90`).
