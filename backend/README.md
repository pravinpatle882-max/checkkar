# CyberShield AI — Backend (Stages 1 & 2)

Explainable Multi-Layer AI-Powered Cyber Threat Detection and Intelligence Platform.

## Features
- **Layer 1 — Phishing URL Detection (Calibrated HistGradientBoosting + Hybrid Rules):** Extracts 24 static lexical/entropy/Tranco features (never fetches/visits URLs), isolates free-platform subdomains (`pages.dev`, `vercel.app`, `github.io`, `webflow.io`, `framer.app`, etc.) with Tranco tenant-subdomain override, enriches optionally via local OpenPhish/PhishTank feed + direct IANA RDAP bootstrap (`iana_rdap_dns.json`, per-host rate limiting, backoff retries, `2s` budget, `EXTERNAL_LOOKUPS=on|off` default `off`), and emits `verdict_display` (`"No threat detected (unverified)"` for unverified clean sites vs `"Safe"` strictly for trusted lists).
- **Layer 2 — Suspicious Login Detection (Isolation Forest + Rules):** Evaluates time, failed bursts, new device/country, travel distance, and frequency into a 0–100 risk score with human-readable reasons.
- **Layer 3 — Network Log Threat Analyzer (Random Forest + Behavioral Aggregation):** Parses uploaded CSV logs (`timestamp, src_ip, dst_ip, dst_port, protocol, bytes, duration, flags`) and detects port scans, traffic spikes, repeated attempts, and unusual ports.
- **Stage 2 Intelligence & SOC Platform:**
  - **JWT + bcrypt Authentication** (`POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`) protecting all `/api/*` routes except `/health` and `/api/auth/*`.
  - **Event Correlation Engine** (`GET /api/incidents`, `GET /api/incidents/{id}`, `POST /api/incidents/correlate`) linking URL, Login, and Network events by `user_id` or `source_ip` within a configurable time window (default `30` minutes) using configurable weighted risk + multi-source bonus.
  - **History, Dashboard & Alerts** (`GET /api/history/urls|logins|network`, `GET /api/dashboard/summary`, `GET /api/alerts/recent`).
  - **AI Explanation with Template Fallback** (`POST /api/explain`) using Gemini (`GEMINI_API_KEY`, configurable `GEMINI_MODEL`, 8s timeout) sending ONLY ML outputs, with automatic `"source": "template"` fallback.
  - **Incident Reports & PDF Export** (`POST /api/reports/generate`, `GET /api/reports`, `GET /api/reports/{id}`, `GET /api/reports/{id}/pdf` via ReportLab).
  - **Live Demo Seeder** (`POST /api/demo/seed`, `DELETE /api/demo/reset`).

---

## Setup & Training Commands

```powershell
cd "cybershield-ai\backend"

# 1. Create environment file and fill in secrets (JWT_SECRET_KEY, optional GEMINI_API_KEY)
copy .env.example .env

# 2. Install dependencies
python -m pip install -r requirements.txt

# 3a. Prepare real balanced Phishing URL dataset (150,000 length-matched rows from phishing_site_urls.csv + top-1m.csv)
python -m ml.prepare_real_dataset

# 3b. Train Phishing URL classifier & evaluate honestly (300 unknown-legit + 200 OpenPhish URLs)
python -m ml.train_phishing_model
python -m ml.evaluate_honest --external off
python -m ml.evaluate_honest --external on --audit-rdap

# Optional: download fresh unseen dated OpenPhish evaluation snapshot
python -m ml.fetch_fresh_eval

# Or run the scheduled full feed + feedback retrain pipeline
python -m ml.retrain

# Or generate synthetic login/network datasets and train all 3 models
python -m ml.train_all

# Optional: Retrain Phishing URL model on a Kaggle / PhishTank CSV (columns: url, label)
python ml/train_phishing_model.py --data path\to\dataset.csv
```

---

## Run the Server

```powershell
cd "cybershield-ai\backend"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- Swagger UI: http://127.0.0.1:8000/docs
- Public Health Check: http://127.0.0.1:8000/health

---

## Quick Stage 2 API Flow (PowerShell)

```powershell
# 1. Register user and capture JWT
$auth = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/auth/register" `
  -ContentType "application/json" `
  -Body '{"username":"analyst1","email":"analyst1@example.com","password":"StrongPassword123!"}'
$headers = @{ Authorization = "Bearer $($auth.access_token)" }

# 2. Seed 7-day telemetry + Critical correlated incident
$seed = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/demo/seed" -Headers $headers
$incidentId = $seed.critical_incident_ids[0]

# 3. View Dashboard Summary & Correlated Incidents
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/dashboard/summary" -Headers $headers
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/incidents/$incidentId" -Headers $headers

# 4. Explain Incident (Gemini if GEMINI_API_KEY set, otherwise automatic template fallback)
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/explain" -Headers $headers `
  -ContentType "application/json" -Body "{`"event_type`":`"incident`",`"event_id`":$incidentId}"

# 5. Generate Report & Download PDF
$report = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/reports/generate" -Headers $headers `
  -ContentType "application/json" -Body "{`"incident_id`":$incidentId}"
Invoke-WebRequest -Uri "http://127.0.0.1:8000/api/reports/$($report.id)/pdf" -Headers $headers -OutFile "incident_report.pdf"

# 6. Reset demo data when done
Invoke-RestMethod -Method Delete -Uri "http://127.0.0.1:8000/api/demo/reset" -Headers $headers
```
