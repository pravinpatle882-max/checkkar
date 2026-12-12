# CyberShield AI — Explainable Multi-Layer Cyber Threat Detection & Intelligence Platform

A full-stack college mini project running locally on `localhost`, combining real Scikit-Learn ML models, FastAPI + SQLite, a multi-layer correlation engine, Gemini AI / template explainability, PDF incident reporting, and a React + Tailwind + Recharts SOC dashboard.

## Project Layout

```text
cybershield-ai/
├── start.bat               # One-click Windows launcher for Backend + Frontend
├── README.md               # Full-stack setup and demo instructions
├── backend/                # FastAPI + SQLAlchemy + Scikit-Learn ML pipeline
│   ├── .env.example
│   ├── requirements.txt
│   ├── app/
│   └── ml/
└── frontend/               # React (Vite) + Tailwind CSS + Recharts + lucide-react
    ├── .env.example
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

- Frontend URL: http://127.0.0.1:5173

---

## 3. Launch Both Together (Windows)

Double-click `cybershield-ai\start.bat` (or run `.\start.bat` from `cybershield-ai\`) to open both the FastAPI backend (`:8000`) and Vite React frontend (`:5173`).

---

## 4. Live Examiner Demo Flow

1. Open http://127.0.0.1:5173 and register/sign in on the split-screen Auth console.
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
- **24 Static Features + Curated Hybrid Rules:** 17 original lexical/entropy features plus `is_punycode`, `digit_to_letter_ratio`, `longest_token_length`, `path_segment_count`, `brand_in_subdomain_or_path`, `min_edit_distance_top_domain` (with leet normalization `0->o`, `1->l/i`, `3->e`, `5->s`, `4->a`, `vv->w`, `rn->m` against a curated ~300-brand list; edit distance 2 allowed only for `>=8` char labels, ignoring common-word additions), and `is_trusted_domain` (Tranco 100k + Indian bank/gov allowlist + `.gov.in`/`.ac.in`/`.edu`). Also flags 3+ hyphen domains containing a brand or phishing keyword.
- **Corroboration Rule & 3-Tier Verdict:** Keeps `label` (`phishing`/`legitimate`) and adds `verdict` (`Safe` `<30%`, `Suspicious` `30–70%`, `Phishing` `>70%`). A URL receives `Phishing` (`>70%`) only if the ML score is high AND at least one rule signal fires; if ML is high on an unknown domain with no rule corroboration, risk is capped at `69%` (`Suspicious`, signal `"Unknown domain, ML-only assessment"`). *Trade-off:* ML-only detections on unknown sites become `Suspicious` rather than `Phishing` to avoid falsely accusing unknown legitimate domains.
- **Model Comparison (Identical 80/20 Split, `30,000` test samples):**
  - Calibrated Random Forest: `91.92%` accuracy, `0.9238` precision, `0.9137` recall, `0.9187` F1.
  - **Calibrated HistGradientBoosting (Winner):** **`92.23%`** accuracy, `0.9264` precision, `0.9175` recall, **`0.9219`** F1.
- **Two Separate Tuning/Holdout Sets + One Frozen Final Set:**
  - `manual_test_urls.csv` (`40` URLs — **used during rule tuning**): **40/40** correct (`0` wrong).
  - `holdout_urls.csv` (`40` URLs — **untouched holdout, never tuned against**): **39/40** label match (`recharts.org` downgraded to `Suspicious` at `69.0%`).
  - `final_test_urls.csv` (`100` URLs — **frozen Phase 1 evaluation, never tuned against**, `50` legitimate including unknown small sites + `50` recent phishing not in `known_phishing_urls.txt`): **97/100** correct (`50/50` phishing caught; `0/50` legitimate falsely marked `Phishing`; `3` unknown legitimate URLs landed in `Suspicious` `52–69%`).

## 6. Phase 1 Public-Beta Upgrade (`public-beta` Branch)

- **Threat Intelligence Layer (`backend/app/services/threat_intel.py`):**
  - Loads `backend/ml/data/known_phishing_urls.txt` into memory at startup (matched by exact URL and registered domain).
  - Optional Google Safe Browsing Lookup v4 (`GOOGLE_SAFE_BROWSING_API_KEY` in `.env`, `3s` timeout, skips silently if key is missing or call fails).
- **RDAP Domain Age & Optional Certificate Transparency (`domain_age.py`, `cert_transparency.py`):**
  - Queries public RDAP (`https://rdap.org/domain/<registered_domain>`, `3s` timeout) and optionally `crt.sh` (`2s` timeout), cached for **24 hours** in SQLite (`domain_intel_cache`).
  - Emits `"Domain registered less than 30 days ago"` (strong) or `"less than 180 days"` (mild) and returns `domain_age_days` (`null` if unknown).
- **Scanner Privacy & Safety:** Never visits or connects to the scanned URL itself; external lookups send **only the extracted registered domain** (never paths or query strings). Everything works offline when keys/network are unavailable.
- **`data_sources` & User Feedback (`POST /api/feedback`):**
  - URL scan responses include `data_sources` (checks that actually ran: `ML`, `rules`, `local feed`, `Safe Browsing`, `RDAP`, `crt.sh`) displayed as chips in the UI, plus a **Report wrong result** button saving corrections to `scan_feedback`.
- **Scheduled Retraining (`backend/ml/retrain.py`):**
  - Run `python -m ml.retrain` (or `python ml/retrain.py --feed-url <url>`) to merge fresh feeds + analyst feedback, rebuild the dataset, and retrain the winning model.

---

## 7. Limitations and Future Work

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
