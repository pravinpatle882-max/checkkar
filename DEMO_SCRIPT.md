# CyberShield AI — 5-Minute Examiner Demo Script

> **Pre-Demo Launch (30 seconds before examiner arrives):**
> 1. Double-click `cybershield-ai\start.bat`. Both FastAPI (`:8000`) and Vite (`:5173`) launch, and `http://localhost:5173` opens automatically.
> 2. Sign in (or register an analyst account like `analyst1` / `StrongPassword123!`).
> 3. Go to **Settings** → click **Reset and Re-seed Demo** so you start from a clean, deterministic 7-day dataset with a pre-built **Critical** multi-layer incident (`demo.victim` / `185.220.101.45`).

---

## 0:00 – 0:25 | Quick Intro (Dashboard)
- **Where you are:** **Dashboard** (`/`)
- **What to say:**
  > "This is CyberShield AI, an explainable multi-layer cyber threat detection platform running locally on FastAPI, Scikit-Learn, SQLite, and React. Rather than checking one signal in isolation, it evaluates URLs, login behavior, and network logs with three trained ML models and correlates them into unified security incidents."
- Point briefly at the 4 KPI cards, **Security Health** radial gauge, 7-day trend, and **Recent Security Alerts**.

---

## 0:25 – 1:20 | Step 1: Phishing URL Scan
- **Click:** Sidebar → **URL Scanner** (`/url-scanner`)
- **Click:** **Try: Phishing URL** (`http://paypal-verify-login.9x8k2m.xyz/account/confirm?id=998123`)
- **Type in optional linking fields:**
  - `user_id`: `demo.victim`
  - `source_ip`: `185.220.101.45`
- **Click:** **Scan URL**
- **What to say:**
  > "Our Random Forest classifier inspects 17 static lexical and entropy features—like URL length, suspicious keywords, TLD risk, and hostname Shannon entropy—purely from the string. It never fetches or visits the URL, so malicious links cannot trigger payloads. Here it flags the URL as Phishing and shows the exact top 5 feature contributions computed locally across the forest's decision paths."

---

## 1:20 – 2:00 | Step 2: AI Explanation
- **Click:** **Explain with AI** (on the URL scan result card)
- **What to say:**
  > "Next, analysts need actionable plain-English context. We send only the ML outputs—never raw untrusted inputs—to Gemini, and Gemini is never allowed to override the ML verdict. It returns four fixed sections: what was detected, why it is dangerous, severity, and recommended actions. Notice the badge shows **Template** (or **Gemini** if an API key is configured)—if the Gemini key is absent or times out after 8 seconds, it automatically falls back to a deterministic template built from the top ML features."

---

## 2:00 – 2:45 | Step 3: Incident Report & PDF Export
- **Click:** **Generate Report** (on the URL Scanner card — because `user_id=demo.victim` links into the correlated attack chain, it immediately generates a formal Incident Report and opens **Incident Reports** `/reports`).
- **Click:** **Copy Summary**, then click **Download PDF**.
- **What to say:**
  > "From an incident, the SOC analyst can generate a persistent Incident Report containing the evidence, layer ML scores, AI explanation, and remediation steps—and export a formatted PDF generated on the backend with ReportLab via an authenticated JWT blob download."

---

## 2:45 – 3:30 | Step 4: Suspicious Login Detection
- **Click:** Sidebar → **Login Monitor** (`/login-monitor`)
- **Click:** **Simulate Suspicious Login** (fills `hour=3`, `failed_attempts=7`, `new_device=true`, `new_country=true`, `distance=6400 km`, `frequency=15`)
- **Click:** **Analyze Login Event**
- **What to say:**
  > "Layer 2 protects authentication using an unsupervised Isolation Forest trained on normal diurnal login baselines, paired with transparent security rules. Together they output a 0–100 risk score, an anomaly flag, and clear human-readable reasons such as brute-force failures, off-hours activity, new device + country, and impossible travel distance."

---

## 3:30 – 4:20 | Step 5: Correlated Critical Incident
- **Click:** Sidebar → **Threat Intel** (`/threat-intelligence`)
- **Click:** Select the **Critical** incident for `demo.victim` (`185.220.101.45`)
- **What to say:**
  > "Here is where the multi-layer intelligence comes together. Our correlation engine links URL, Login, and Network events sharing a `user_id` or `source_ip` within a 30-minute window using a transparent weighted formula—`0.35 × URL + 0.35 × Login + 0.30 × Network` plus a `+30` multi-source bonus when all three layers fire. Looking at the vertical timeline, you can see the full attack chain: first the user scanned a phishing URL, 10 minutes later an attacker logged in from a new country, and minutes after that unusual outbound exfiltration and port `4444` traffic appeared."
- *(Optional 10-second bonus if asked about Layer 3: click **Network Analyzer** → **Use Sample Log (30 Flows)** to show port scan, SSH brute force, byte spike, and backdoor port detections.)*

---

## 4:20 – 5:00 | Step 6: Model Performance & Wrap-Up
- **Click:** Sidebar → **Model Metrics** (`/models`)
- **What to say:**
  > "Finally, all three models are real trained Scikit-Learn models—not hardcoded outputs. Here you can inspect Accuracy, Precision, Recall, F1-score, and the confusion matrices rendered at training time on realistic overlapping datasets with label noise (`93.67%` for Phishing URL, `93.42%` for Login Anomaly, and `96.00%` for Network Threat Analysis). You can also retrain the Phishing model on a real Kaggle or PhishTank CSV with a single `--data` CLI flag. Thank you—I am ready for questions."
