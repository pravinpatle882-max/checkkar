# CyberShield AI — Explainable Multi-Layer Cyber Threat Detection & Intelligence Platform

A full-stack explainable cyber threat detection platform combining trained Scikit-Learn ML models (Phishing URL, Suspicious Login, and Network Log analysis), FastAPI + SQLAlchemy (`SQLite` locally / `PostgreSQL` + `Alembic` in production), a multi-layer correlation engine, Gemini AI / deterministic template explainability, ReportLab PDF incident reporting, and a React + Tailwind + Recharts SOC dashboard.

> **Live Deployment & Security:** See [DEPLOY.md](./DEPLOY.md) for Render (PostgreSQL + Docker backend) and Vercel (React frontend) deployment, and [SECURITY.md](./SECURITY.md) for implemented hardening controls.

## Project Layout

```text
cybershield-ai/
├── start.bat               # One-click Windows launcher for Backend + Frontend
├── docker-compose.yml      # Production Docker stack (Postgres, Redis, Backend, Nginx Frontend)
├── DEPLOY.md               # Step-by-step Render + Vercel + Docker deployment guide
├── SECURITY.md             # Phase 2 security controls, boundaries & reporting
├── DEMO_SCRIPT.md          # 5-minute examiner walkthrough script
├── VIVA_QA.md              # 20 examiner Q&As based on the implementation
├── README.md               # Full-stack setup, evaluations, and deployment notes
├── backend/                # FastAPI + Alembic + SQLAlchemy + Scikit-Learn ML pipeline
│   ├── .env.example
│   ├── Dockerfile
│   ├── alembic/
│   ├── requirements.txt
│   ├── app/
│   └── ml/
└── frontend/               # React (Vite) + Tailwind CSS + Recharts + lucide-react
    ├── .env.example
    ├── Dockerfile
    ├── nginx.conf
    ├── vercel.json
    ├── package.json
    └── src/
```

---

## 1. Backend Setup & Training

```powershell
cd cybershield-ai\backend
copy .env.example .env
python -m pip install -r requirements.txt
# Prepare real balanced Phishing URL dataset (50,000 rows from phishing_site_urls.csv + top-1m.csv)
python -m ml.prepare_real_dataset

# Train Phishing URL Calibrated Random Forest on the prepared real dataset
python -m ml.train_phishing_model

# Evaluate on the 40 test-only manual URLs
python -m ml.evaluate_manual_urls

# Or train all 3 models (uses synthetic generators for login & network)
python -m ml.train_all
```

Optional: retrain the Phishing URL Random Forest on any external CSV (`url,label` columns):

```powershell
python ml/train_phishing_model.py --data path\to\dataset.csv
```

Run the backend manually:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- Swagger UI: http://127.0.0.1:8000/docs
- Health Check: http://127.0.0.1:8000/health

---

## 2. Frontend Setup

```powershell
cd cybershield-ai\frontend
copy .env.example .env
npm install
npm run dev
```

- Frontend URL: http://localhost:5173

---

## 3. Launch Both Together (Windows)

Double-click `cybershield-ai\start.bat` (or run `.\start.bat` from `cybershield-ai\`) to open both the FastAPI backend (`:8000`) and Vite React frontend (`:5173`).

---

## 4. Live Examiner Demo Flow

1. Open http://localhost:5173 and register/sign in on the split-screen Auth console.
2. Go to **Settings** → click **Load Demo Data** (seeds 7-day telemetry using real ML models + a Critical 3-layer attack chain).
3. Go to **Dashboard** to view KPI cards, Security Health gauge, 7-day trend, severity donut, and recent alerts.
4. Go to **URL Scanner**, try a phishing sample, inspect the top-5 feature contributions chart, click **Explain with AI**, and check the **Gemini / Template** badge.
5. Go to **Login Monitor**, click **Simulate Suspicious Login**, and inspect Isolation Forest + rule reasons.
6. Go to **Network Analyzer**, click **Use Sample Log (30 Flows)** to detect port scans, brute force, traffic spikes, and unusual ports.
7. Go to **Threat Intel** to inspect the Critical correlated incident (`URL → Login → Network` timeline & weighted breakdown) and click **Generate Report**.
8. Go to **Incident Reports** and click **Download PDF** to export the ReportLab PDF report.

See [DEMO_SCRIPT.md](./DEMO_SCRIPT.md) for the full 5-minute spoken walkthrough and [VIVA_QA.md](./VIVA_QA.md) for 20 examiner Q&As.

---

## 5. Phishing Model Upgrade (Real Data, Length-Matched + Hybrid Scoring)

- **Real Datasets Used:**
  - `phishing_site_urls.csv` (`549,346` raw rows: `392,924` `good` / `156,422` `bad`)
  - `top-1m.csv` (Tranco top-1M domains; top `100,000` saved offline to `backend/ml/data/trusted_domains.txt`)
  - [prepare_real_dataset.py](backend/ml/prepare_real_dataset.py) builds a clean, deduplicated, length-matched **150,000-row** CSV (`75,000` `phishing` + `75,000` `legitimate`), normalizing **both** classes identically to `https://` and applying length-bucket stratified resampling so URL length cannot act as a shortcut (mean length `61.1` vs `60.6`, median `50.0` vs `50.0`).
- **24 Static Features + Curated Hybrid Rules:** 17 original lexical/entropy features plus `is_punycode`, `digit_to_letter_ratio`, `longest_token_length`, `path_segment_count`, `brand_in_subdomain_or_path`, `min_edit_distance_top_domain` (strictly comparing the **full registered-domain label** with `len >= 5` and edit distance `<= 1` after leet normalization `0->o`, `1->l/i`, `3->e`, `5->s`, `4->a`, `vv->w`, `rn->m` against a dedicated list of real impersonated brands—no Tranco CDN/misc domains), and `is_trusted_domain` (Tranco 100k + Indian bank/gov allowlist + `.gov.in`/`.ac.in`/`.edu`). Free subdomain / private-PSL platforms (`pages.dev`, `vercel.app`, `github.io`, `netlify.app`, `workers.dev`, `webflow.io`, `framer.app`, `square.site`, `wasmer.app`, `godaddysites.com`, `weeblysite.com`, `craftum.io`, `azurefd.net`, `eu.cc`, etc.) isolate `<tenant>.<platform>` as an independent unknown owner, emit `"Hosted on a free subdomain platform (content cannot be judged from the URL)"`, and only boost risk when a brand/keyword/lookalike appears or `ML >= 85%`. Any remaining Tranco-only domain with a tenant-style subdomain and `ML >= 85%` overrides trusted reduction (`69%` `Suspicious`, `"Hosted on a shared platform; ML score is high"`).
- **Honest Verdict Wording & Corroboration Rule:** Keeps JSON `label` (`phishing`/`legitimate`) and `verdict` (`Safe` `<30%`, `Suspicious` `30–70%`, `Phishing` `>70%`) stable, and adds `verdict_display`: `"Safe"` is shown **only** for trusted-list / allowlist domains, whereas low-risk unknown domains display **`"No threat detected (unverified)"`**, alongside `"This is a prediction, not a guarantee"` under every result. Hard deception rules (typosquatting, brand abuse, raw IP, `@`, punycode) produce `Phishing`; ML-only or weak-TLD hits on unknown domains cap at `69%` (`Suspicious`).
- **Model Comparison (Identical 80/20 Split, `30,000` test samples):**
  - Calibrated Random Forest: `93.14%` accuracy, `0.9313` precision, `0.9315` recall, `0.9314` F1.
  - **Calibrated HistGradientBoosting (Winner):** **`93.70%`** accuracy, `0.9388` precision, `0.9350` recall, **`0.9369`** F1.
- **Honest Evaluation Results (Phase 1c, Local Feed Disabled):**
  - *Methodology Disclosure:* **72.5% (`145/200`, ~70%)** of `eval_real_phishing_200.csv` originally fell on free hosting platforms (`80.0%` / `160/200` after extending to site builders). Inspecting the 15 misses from the first 200-URL run directly influenced extending the free-platform suffix list and adding the Tranco tenant-subdomain override; use `python -m ml.fetch_fresh_eval` to test on completely fresh dated OpenPhish snapshots without tuning.
  - **Unknown-Legitimate (`eval_unknown_legit_300.csv`, 300 Tranco ranks `100,001–1,000,000`, excluded from training):**
    - Both `EXTERNAL_LOOKUPS=off` and `on`: `271/300` No threat detected (unverified) (`90.33%`), `29/300` Suspicious (**`9.67%`** false-warning rate), **`0/300` Phishing (`0.00%` false-phishing rate)**.
  - **Real-Phishing (`eval_real_phishing_200.csv`, 200 live OpenPhish URLs not in feed or training):**
    - `EXTERNAL_LOOKUPS=off` and `on`: `42/200` Phishing (`21.00%`), `156/200` Suspicious (`78.00%`), `2/200` missed (`1.00%` miss rate) -> **`198/200 = 99.00%` catch rate**.
    - *Subset Breakdown:* **Free-Platform (`160/200` = `80.0%`):** `39` Phishing, `121` Suspicious, `0` missed (**`100.00%`** catch rate). **Normal-Domain (`40/200` = `20.0%`):** `3` Phishing, `35` Suspicious, `2` missed (**`95.00%`** catch rate).
  - **False-Warning Cost on Legitimate Free-Platform Sites (`eval_legit_platform_100.csv`, 100 docs/portfolio/demo URLs):**
    - *Before softening the platform rule (unconditional `>= 34%` floor):* `0/100` clean, `98` Suspicious, `2` Phishing -> **`100.00%` false-warning rate**, `2.00%` false-phishing rate.
    - *After softening (raise risk only on brand/keyword/lookalike or `ML >= 85%`):* `1/100` clean, `97` Suspicious, `2` Phishing -> **`99.00%` false-warning rate**, `2.00%` false-phishing rate (because raw ML alone still scores multi-hyphen `.github.io`/`.vercel.app`/`.netlify.app`/`.pages.dev` URLs high).

## 6. Phase 1 / 1b / 1c Public-Beta Upgrade (`public-beta` Branch)

- **Threat Intelligence Layer (`backend/app/services/threat_intel.py`):**
  - Loads a real phishing feed placed at `backend/ml/data/known_phishing_urls.txt` into memory at startup (matched by exact URL and dedicated phishing domain—shared hosting domains and URL shorteners only match by exact URL so legitimate tenants are never blocked). **Never requests any URL in the feed.** Settings displays `"Threat feed not loaded: detection is limited to ML and rules"` whenever `known_phishing_urls.txt` is empty.
  - Optional Google Safe Browsing Lookup v4 (`GOOGLE_SAFE_BROWSING_API_KEY` in `.env`, query registered domain only).
- **Authoritative IANA RDAP Bootstrap & External Lookup Coverage (`domain_age.py`, `ENABLE_CRT_SH=false`):**
  - Replaces `rdap.org` with the **IANA RDAP DNS bootstrap** (`https://data.iana.org/rdap/dns.json`, cached at `backend/ml/data/iana_rdap_dns.json`), calling registry RDAP servers directly with per-host rate limiting (`0.20s`) and exponential backoff retries within a **2.0-second budget**. `crt.sh` is disabled by default (`ENABLE_CRT_SH=false`) because upstream timeouts were `100%` (`0/500`).
  - **Direct Non-Platform RDAP Coverage Audit (`335` unique non-platform domains, `2.0s` budget):** **`164/335` (`48.96%`) returned domain age** (`165/335` answered including `1` without registration date), `72` TLDs had no IANA RDAP server (`no_iana_bootstrap`), `97` timed out within `2.0s`, `1` returned HTTP `404`, and `0` hit HTTP `429`. During bulk evaluation with `EXTERNAL_LOOKUPS=on`, `17/300` unknown-legitimate and `1/200` OpenPhish URLs completed RDAP within the parallel 2s window.
- **Downloading Real Feeds (`backend/ml/data/known_phishing_urls.txt`) & Usage Terms:**
  - **OpenPhish Community Feed** *(free for non-commercial / academic research; do not redistribute raw feeds commercially — see https://openphish.com/terms.html)*:
    ```powershell
    Invoke-WebRequest -Uri "https://openphish.com/feed.txt" -OutFile "cybershield-ai\backend\ml\data\known_phishing_urls.txt"
    ```
  - **PhishTank Verified Online Feed** *(free community-verified feed; register for an app key and follow PhishTank API/usage terms at https://phishtank.org/api_info.php; extract the `url` column one URL per line)*:
    ```powershell
    # After downloading online-valid.csv from PhishTank:
    python -c "import pandas as pd; df=pd.read_csv('online-valid.csv'); open(r'cybershield-ai\backend\ml\data\known_phishing_urls.txt','w',encoding='utf-8').write('\n'.join(df['url'].dropna().astype(str))+'\n')"
    ```
- **Latency (`EXTERNAL_LOOKUPS=on|off`, Default `off` in Development):**
  - `EXTERNAL_LOOKUPS=off`: **p50 = `62.55 ms`**, **p95 = `72.25 ms`** (max `73.08 ms`).
  - `EXTERNAL_LOOKUPS=on` (cold cache, parallel `2.0s` budget): **p50 = `2052.92 ms`**, **p95 = `2065.09 ms`**.
- **Scanner Privacy & Safety:** Never visits or connects to the scanned URL itself; external lookups send **only the extracted registered domain** (never paths or query strings). Everything works offline when keys/network are unavailable.
- **Feedback Safety, Admin Review & Fresh Evaluation (`POST /api/feedback`, `GET /api/admin/feedback`, `PATCH /api/admin/feedback/{id}/review`):**
  - User feedback (`POST /api/feedback`) defaults to `reviewed = false`; admins review submissions via `GET /api/admin/feedback` and `PATCH /api/admin/feedback/{id}/review` (`403 Forbidden` for non-admin analysts). `python -m ml.retrain` uses **only** `WHERE f.reviewed = 1`.
  - Run `python -m ml.fetch_fresh_eval` to download a fresh OpenPhish feed snapshot excluding all training, feed, and prior evaluation URLs into a dated `eval_fresh_phishing_YYYY-MM-DD.csv`.

---

## 7. What This Scanner Cannot Detect

Based directly on our Phase 1c out-of-distribution evaluations (`eval_unknown_legit_300.csv`, `eval_real_phishing_200.csv`, and `eval_legit_platform_100.csv`):
- **Clean-looking custom or compromised phishing domains not yet in a loaded threat feed:** Normal-domain URLs without typosquatting, brand keywords in subdomains, or high-risk lexical signals scored `Safe` (`No threat detected (unverified)`) when local feeds and Safe Browsing were absent—specifically `https://metamask-backups.hbizz.com/auth/verify.php` (`10.9%` risk) and `https://mydpd.eeaxa.help/track-ch` (`11.8%` risk).
- **Legitimate vs. phishing content on shared free hosting platforms from URL strings alone:** Because `72.5%–80.0%` of live OpenPhish lures sit on free hosting platforms (`pages.dev`, `vercel.app`, `github.io`, `webflow.io`, `framer.app`, etc.) while legitimate developer docs on the exact same platforms (`eval_legit_platform_100.csv`) trigger a **`99.00%` false-warning rate** (post-softening; `100.00%` before), static URL inspection alone cannot reliably distinguish a real project page from a phishing kit hosted on the same platform without an active threat feed or page-content inspection.
- **Newly emerging site builders / SaaS hosts not yet in the platform list or Tranco tenant override:** Unrecognized multi-tenant domains without tenant subdomains can still inherit Tranco root-domain reduction until added to the platform suffix list.
- **Live HTML/DOM content, visual brand spoofing, cloaked JavaScript, and multi-hop redirects:** CyberShield AI never fetches the target URL, so it cannot inspect rendered login forms, logos, or redirect destinations behind benign-looking links or QR codes.
- **Complete external coverage under low-latency budgets:** `crt.sh` timed out `100%` (`0/500`) and is disabled by default; Google Safe Browsing requires a configured API key (`0/500` when unset); and direct IANA RDAP returned age for **`48.96%` (`164/335`)** of non-platform domains within `2.0s` (with `72` unsupported ccTLDs and `97` slow/timed-out registries).

---

## 8. Phase 2 Security Hardening

Public-beta security controls are documented in detail in [SECURITY.md](SECURITY.md) and include:
- `ENVIRONMENT=development|production` gate (production disables `/api/demo/*`, `/docs`, `/redoc`, and `/openapi.json`).
- Minimum 10-char strong password policy, 5-attempt / 15-min account lockout, email verification and password reset (`ConsoleEmailProvider` in dev, `SMTPEmailProvider` in production), `httpOnly; Secure; SameSite=Lax` cookie sessions (`15m` access / `7d` rotating refresh), and double-submit `X-CSRF-Token` validation.
- Per-IP/user rate limits via `slowapi`, strict per-user data isolation (`owner_user_id`), security response headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), explicit `ALLOWED_ORIGINS` CORS, `2 MB` / `20,000`-row in-memory CSV upload enforcement, delimited Gemini prompt-injection guards, and log redaction.

### Deployment note: cookies

Because authentication uses `httpOnly; Secure; SameSite=Lax` cookies (`cybershield_access`, `cybershield_refresh`) and a double-submit `cybershield_csrf` cookie, **the frontend and backend must share a site (same parent registrable domain) or use a same-origin reverse-proxy rewrite for `/api`, `/health`, and `/metrics`**:
- Browsers **do not send `SameSite=Lax` cookies on cross-site `fetch()` / XHR API calls** (for example, hosting the React app on `app.vercel.app` while calling `api.onrender.com` directly will silently omit auth and CSRF cookies and cause `401` / `403` errors).
- **Recommended deployment topologies:**
  1. **Reverse-proxy rewrite (simplest):** Serve both the built frontend and FastAPI under the same origin (e.g., Nginx, Caddy, Cloudflare, or Vercel `rewrites`) forwarding `/api/*`, `/health`, and `/metrics/*` to FastAPI, with `VITE_API_URL=` empty (the default used by `vite.config.js` in dev).
  2. **Same parent domain over HTTPS:** Host `https://app.yourdomain.com` and `https://api.yourdomain.com` behind HTTPS so they share the same registrable site (`yourdomain.com`), and list `https://app.yourdomain.com` in `ALLOWED_ORIGINS`.

### Running OWASP ZAP Baseline Scan Locally

GitHub Actions (`.github/workflows/security-ci.yml`) runs a non-blocking OWASP ZAP baseline scan (`ghcr.io/zaproxy/zaproxy:stable zap-baseline.py`) against the FastAPI server on every push/PR to `main` or `public-beta` and uploads `zap-report.html` / `zap-report.json`.

To run the same scan locally with Docker while FastAPI is running on port `8000`:

```powershell
# Windows / macOS Docker Desktop (use host.docker.internal to reach localhost:8000)
mkdir -Force zap-reports
docker run --rm -v "${PWD}\zap-reports:/zap/wrk/:rw" ghcr.io/zaproxy/zaproxy:stable `
  zap-baseline.py -t http://host.docker.internal:8000/health -r zap-report.html -J zap-report.json -I
```

```bash
# Linux (direct host networking)
mkdir -p zap-reports
docker run --rm --network host -v "$(pwd)/zap-reports:/zap/wrk/:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://127.0.0.1:8000/health -r zap-report.html -J zap-report.json -I
```

Open `zap-reports/zap-report.html` afterwards to inspect any passive alerts or header recommendations.

---

## 9. Limitations and Future Work

### Current Limitations
- **Text-Only + Registered-Domain External Checks:** Phishing detection inspects static URL strings plus optional registered-domain lookups (local feed, Safe Browsing, RDAP age, `crt.sh`). It still does **no live page content/DOM inspection**, **no target TLS handshake**, and **no WHOIS parsing beyond public RDAP**.
- **Mixed / Synthetic Data for Login & Network Layers:** While the Phishing URL model now trains on 150,000 real/Tranco-backed URLs, the Login and Network models still use synthetic training datasets (`login_events.csv`, `network_logs_train.csv`).
- **Hand-Set Rule & Correlation Weights:** The URL hybrid rule adjustments, deterministic login rule points, and multi-layer correlation weights (`0.35 / 0.35 / 0.30` plus `+15 / +30` bonus) are manually tuned heuristics rather than learned meta-weights.
- **No Real-Time Packet Capture:** Network analysis inspects uploaded CSV log batches (`POST /api/network/analyze`) rather than streaming live packets (`libpcap`/`Zeek`/NetFlow).
- **Single-Node SQLite Storage:** Suitable for local demos and single-host evaluation, not distributed SOC ingestion.

### Future Work
- Retrain all three layers on benchmark public corpora (PhishTank/OpenPhish, CIC-IDS2017/UNSW-NB15, and real IAM audit logs) with analyst feedback loops.
- Add live syslog / NetFlow / Zeek stream ingestion via WebSockets or message queues instead of manual CSV uploads.
- Replace static correlation weights with a learned meta-classifier or Bayesian risk model calibrated from historical analyst-confirmed incidents.
- Add role-based access control (RBAC), SIEM webhook alerting (Slack/SOAR), and PostgreSQL migration for production deployment.
