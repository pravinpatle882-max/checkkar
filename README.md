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
- **24 Static Features + Curated Hybrid Rules:** 17 original lexical/entropy features plus `is_punycode`, `digit_to_letter_ratio`, `longest_token_length`, `path_segment_count`, `brand_in_subdomain_or_path`, `min_edit_distance_top_domain` (strictly comparing the **full registered-domain label** with `len >= 5` and edit distance `<= 1` after leet normalization `0->o`, `1->l/i`, `3->e`, `5->s`, `4->a`, `vv->w`, `rn->m` against a dedicated list of real impersonated brands—no Tranco CDN/misc domains), and `is_trusted_domain` (Tranco 100k + Indian bank/gov allowlist + `.gov.in`/`.ac.in`/`.edu`). Also flags 3+ hyphen domains containing a brand or phishing keyword.
- **Corroboration Rule & 3-Tier Verdict:** Keeps `label` (`phishing`/`legitimate`) and adds `verdict` (`Safe` `<30%`, `Suspicious` `30–70%`, `Phishing` `>70%`). High-confidence hard deception rules (typosquatting, brand abuse in subdomain/path, raw IP, `@`, punycode) remain `Phishing`, while ML-only or weak-TLD detections on unknown domains cap at `69%` (`Suspicious`, `"Unknown domain, ML-only assessment"`).
- **Model Comparison (Identical 80/20 Split, `30,000` test samples):**
  - Calibrated Random Forest: `93.13%` accuracy, `0.9310` precision, `0.9315` recall, `0.9313` F1.
  - **Calibrated HistGradientBoosting (Winner):** **`93.67%`** accuracy, `0.9391` precision, `0.9339` recall, **`0.9365`** F1.
- **Honest Out-of-Distribution Evaluation (Phase 1b, Never Tuned Against):**
  - **Unknown-Legitimate (`300` URLs from Tranco ranks `100,001–1,000,000`, excluded from training, feed/external disabled):**
    - *Before unknown-domain retraining:* `243/300` Safe (`81.00%`), `57/300` Suspicious (**`19.00%`** false-warning rate), `0/300` Phishing (`0.00%` false-phishing rate).
    - *After retraining with additional Tranco 100k–1M unknown domains in the legitimate class (evaluation domains excluded):* `270/300` Safe (`90.00%`), `30/300` Suspicious (**`10.00%`** false-warning rate), `0/300` Phishing (**`0.00%`** false-phishing rate).
  - **Real-Phishing (`200` live OpenPhish URLs not in local feed or training data, evaluated with local feed & external lookups DISABLED):**
    - `34/200` Phishing (`17.00%`), `34/200` Suspicious (`17.00%`), `132/200` Safe (`66.00%` missed / false-negative rate), **Total Flagged Rate (`Phishing + Suspicious`): `68/200 = 34.00%`**.
    - *Why static ML misses many live OpenPhish URLs:* Modern phishing campaigns frequently host lures on legitimate shared/cloud platforms (`pages.dev`, `vercel.app`, `github.io`, `trycloudflare.com`) whose root domains sit in Tranco top 100k—demonstrating honestly why real-time phishing feeds (OpenPhish / PhishTank / Safe Browsing) and RDAP age are essential alongside lexical ML.

## 6. Phase 1 / 1b Public-Beta Upgrade (`public-beta` Branch)

- **Threat Intelligence Layer (`backend/app/services/threat_intel.py`):**
  - Loads a real phishing feed placed at `backend/ml/data/known_phishing_urls.txt` into memory at startup (matched by exact URL and dedicated phishing domain—shared hosting domains like `github.io`, `pages.dev`, `vercel.app`, `workers.dev`, and URL shorteners only match by exact URL so legitimate tenants are never blocked). **Never requests any URL in the feed.**
  - Optional Google Safe Browsing Lookup v4 (`GOOGLE_SAFE_BROWSING_API_KEY` in `.env`, query registered domain only).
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
- **Latency & Bounded Parallel External Lookups (`EXTERNAL_LOOKUPS=on|off`):**
  - Controlled via `EXTERNAL_LOOKUPS` in `backend/.env` (**defaults to `off` in development**).
  - When `on`, RDAP, `crt.sh`, and Safe Browsing run in **parallel** in a background thread pool with a **2.0-second overall budget** (`concurrent.futures.wait(..., timeout=2.0)`). Any lookup still pending at 2s is skipped from the immediate response and cached asynchronously into SQLite (`domain_intel_cache`, 24h TTL) if it finishes later.
  - **Measured Latency Benchmark (`n = 20` URLs):**
    - `EXTERNAL_LOOKUPS=off`: **p50 = `62.55 ms`**, **p95 = `72.25 ms`** (max `73.08 ms`).
    - `EXTERNAL_LOOKUPS=on` (cold cache): **p50 = `2052.92 ms`**, **p95 = `2065.09 ms`** (bounded cleanly near 2.0s instead of 6–8s serial waits).
- **Scanner Privacy & Safety:** Never visits or connects to the scanned URL itself; external lookups send **only the extracted registered domain** (never paths or query strings). Everything works offline when keys/network are unavailable.
- **Feedback Safety & Admin Review (`POST /api/feedback`, `GET /api/admin/feedback`, `PATCH /api/admin/feedback/{id}/review`):**
  - User feedback submitted via **Report wrong result** (`POST /api/feedback`) is stored with `reviewed = false` and is **never automatically used for training**.
  - Admin users review submissions via `GET /api/admin/feedback` and approve/reject via `PATCH /api/admin/feedback/{id}/review` (`403 Forbidden` for non-admin analysts).
  - `python -m ml.retrain` queries **only** `WHERE f.reviewed = 1` when building retraining datasets.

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
