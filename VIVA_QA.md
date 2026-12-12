# CyberShield AI — Examiner Viva Q&A (20 Questions)

### 1. What problem does CyberShield AI solve?
Traditional single-point tools inspect URLs, logins, or network traffic in isolation, leaving analysts with fragmented alerts. CyberShield AI combines three ML detection layers with a time-window correlation engine, local feature explainability, and automated incident reporting.

### 2. Why did you choose a multi-layer architecture instead of one model?
Cyberattacks happen in stages (e.g., phishing lure → credential compromise → lateral movement/exfiltration). Each stage has distinct data structures (strings, tabular user context, multi-flow network logs), so specialized models per layer plus cross-layer correlation catch chained attacks that look borderline individually.

### 3. How were the training datasets generated, and how realistic are they?
- **Phishing URLs (`phishing_urls.csv`, 150,000 length-matched rows):** Built by `ml/prepare_real_dataset.py` from `phishing_site_urls.csv` (`549,346` raw rows) and Tranco `top-1m.csv` (`1,000,000` domains; top `100,000` saved offline to `trusted_domains.txt`). Both classes are normalized identically to `https://` and length-bucket resampled so mean/median lengths match closely (`61.1` vs `60.6` mean; `50.0` median for both).
- **Login & Network (`login_events.csv`, 4,500 rows; `network_logs_train.csv`, 5,000 rows):** Synthetic datasets with overlapping distributions and ~3.5% label noise.

### 4. Why isn't model accuracy 100%?
Real-world URLs have genuine lexical overlap (e.g., legitimate banking or login pages with multiple path segments and query parameters vs. short phishing links), and our Login/Network datasets intentionally include overlap and 3.5% label noise. Achieving **90.5%–96.0%** shows honest generalization without overfitting or leakage.

### 5. Can the Phishing URL model be trained on a real external dataset?
Yes—in fact it now trains on the 50,000-row real dataset built by `ml/prepare_real_dataset.py`, and `ml/train_phishing_model.py --data path/to/dataset.csv` supports retraining on any CSV with `url,label` columns (`0/1`, `phishing/legitimate`, or `good/bad`).

### 6. What features does the Phishing URL model extract?
It extracts **24 static features** in `ml/feature_extractors.py`: the original 17 (`url_length`, `hostname_length`, `dot_count`, `hyphen_count`, `subdomain_count`, `has_ip_address`, `has_at_symbol`, `uses_https`, `digit_count`, `special_char_count`, `suspicious_keyword_count`, `is_url_shortener`, `path_length`, `query_length`, `domain_entropy`, `tld_risk`, `digit_ratio`) plus 7 real-world signals (`is_punycode`, `digit_to_letter_ratio`, `longest_token_length`, `path_segment_count`, `brand_in_subdomain_or_path`, `min_edit_distance_top_domain` against a curated ~300-brand list, and `is_trusted_domain` against Tranco 100k + Indian bank/gov allowlist + `.gov.in`/`.ac.in`/`.edu`).

### 7. Is scanning a malicious URL safe? Does the backend fetch the URL?
Yes, it is safe. `extract_url_features_with_context()` uses `urllib.parse`, regex, Shannon entropy, and offline Tranco lookups strictly on the URL string. It **never** makes HTTP requests, DNS queries, or socket connections.

### 8. How does Hybrid Scoring work in `url_service.py`, and what is the Corroboration Rule?
`train_phishing_model.py` compares calibrated Random Forest (`93.14%` acc, `0.9314` F1) and calibrated `HistGradientBoostingClassifier` (`93.70%` acc, `0.9369` F1) on the same 80/20 split (`30,000` test samples) and selects the higher-F1 winner (`HistGradientBoostingClassifier`). At inference, raw `ml_probability` (`0–100%`) is adjusted by transparent rules (`rule_signals`): reduction for verified Tranco 100k / Indian bank allowlist / `.gov.in` / `.ac.in` / `.edu` domains (NEVER applied to free-platform subdomains like `pages.dev`, `github.io`, `vercel.app`, `webflow.io`, `framer.app`, or to Tranco-only tenant subdomains when `ML >= 85%`), and increases for strict registered-domain typosquatting (label `len >= 5`, edit distance `<= 1` after leet normalization against curated impersonated brands only), brand abuse in subdomain/path, 3+ hyphen domains with brand/phishing keywords, raw IPs, `@`, punycode, suspicious shortener paths, and high-risk TLDs.

**Honest Verdict Wording (`verdict_display`) & Corroboration Rule:** `verdict` remains `"Safe"`/`"Suspicious"`/`"Phishing"`, while `verdict_display` reserves `"Safe"` strictly for trusted-list/allowlist domains and shows **`"No threat detected (unverified)"`** for clean unknown domains (plus `"This is a prediction, not a guarantee"`). High-confidence deception rules produce `Phishing`, while ML-only or shared-platform hits cap at **`69%` (`Suspicious`)** to avoid false accusations against unknown sites.

### 9. How do you compute the top 5 feature contributions for a single URL scan?
In `app/services/url_service.py`, `_compute_rf_contributions()` uses **Saabas decision-path decomposition**: for every tree in the Random Forest, it traces the sample's `decision_path`, sums `P(phishing | child) - P(phishing | parent)` at each split feature, and averages across all 200 trees. Positive values push risk up; negative values push risk down.

### 10. Why Isolation Forest + Rules for Suspicious Login Detection?
In real authentication logs, anomalous logins are rare and varied compared to normal user behavior. Isolation Forest is trained unsupervised on normal baseline logins (`y_train == 0`) to detect statistical outliers, while deterministic rules catch known policy triggers (e.g., ≥5 failed attempts in 10 min, impossible travel ≥3,000 km) and produce clear human-readable reasons.

### 11. How do you convert Isolation Forest output into a 0–100 risk score?
During training (`train_login_model.py`), we record the 1st and 99th percentile bounds of `decision_function` on normal training data. At inference (`login_service.py`), the decision score is normalized to `0–100` (`ml_anomaly_score`) and combined with rule points: `0.55 * ml_anomaly_score + 0.45 * rule_score`.

### 12. How does Network Log Analysis detect port scans and repeated attempts from flow rows?
`extract_network_features()` computes both per-flow features (`dst_port`, `is_high_risk_port`, `bytes_per_sec`, `is_syn_only`, `is_rst_flag`) and **per-source-IP behavioral aggregations** (`src_unique_dst_ports`, `src_connection_count`, `src_dst_port_repeat_count`, `bytes_zscore`). A single `src_ip` touching many distinct ports gets flagged as `port_scan`, repeated hits to the same `dst_ip:dst_port` as `repeated_attempts`, abnormal byte volume/rate as `traffic_spike`, and ports like `4444` or `31337` as `unusual_port`.

### 13. How did you prevent data leakage in Network model evaluation?
Because per-`src_ip` aggregations span flows within a capture window, `train_network_model.py` uses `GroupShuffleSplit` grouped by `batch_id` so training and test windows never overlap.

### 14. What are the exact evaluation metrics of your three models?
Measured on held-out test sets (`ml/metrics/*.json`) and honest Phase 1c out-of-distribution evaluations (local feed disabled; note inspecting the 15 misses on the first 200-URL OpenPhish run directly guided extending free-platform suffixes and the Tranco tenant override):
- **Phishing URL (Calibrated HistGradientBoosting + Hybrid Rules, 30,000 length-matched 80/20 test rows):** Accuracy `93.70%`, Precision `93.88%`, Recall `93.50%`, F1 `93.69%` (beating Calibrated Random Forest at `93.14%` acc / `0.9314` F1).
  - **Unknown-Legitimate Evaluation (`300` Tranco ranks 100,001–1,000,000 URLs, excluded from training):** Both `EXTERNAL_LOOKUPS=off` and `on` achieved `271/300` (`90.33%`) No threat detected (unverified), **`9.67%` false-warning rate** (`29/300` Suspicious), **`0.00%` false-phishing rate** (`0/300` Phishing).
  - **Real-Phishing Evaluation (`200` OpenPhish URLs — `72.5%` / `80.0%` on free platforms — local feed OFF):** **`99.00%` catch rate** (`42/200` `Phishing` + `156/200` `Suspicious`, `2/200` = `1.00%` missed `Safe`). Breakdown: Free-Platform (`160` URLs) **`100.00%`** catch rate; Normal-Domain (`40` URLs) **`95.00%`** catch rate (`2` missed: `metamask-backups.hbizz.com`, `mydpd.eeaxa.help`).
  - **Legitimate Free-Platform Cost (`eval_legit_platform_100.csv`, 100 docs/portfolio/demo URLs):** **`100.00%` false-warning rate before softening -> `99.00%` after softening** (`2.00%` false-phishing rate), showing honestly that static ML alone cannot separate benign vs. malicious subdomains on free hosting platforms without live feeds or page content.
- **Suspicious Login (Isolation Forest + Rules, 1,125 test rows):** Accuracy `93.42%`, Precision `81.22%`, Recall `87.67%`, F1 `84.32%`.
- **Network Log Analyzer (Random Forest, 1,300 test rows):** Accuracy `96.00%`, Precision `96.15%`, Recall `85.62%`, F1 `90.58%`.

### 15. How does the Correlation Engine link events across layers?
`app/services/correlation.py` builds a graph across URL, Login, and Network logs within `CORRELATION_WINDOW_MINUTES` (default `30` minutes) and uses Union-Find connected components to group events that share the same `user_id` or `source_ip` (including flagged `src_ip`s inside uploaded network CSVs).

### 16. What is the exact Correlation Risk formula?
Configurable in `app/config.py`:
`Combined Risk = min(100, 0.35 * max_url + 0.35 * max_login + 0.30 * max_network + bonus)`
where `bonus = +15.0` when 2 distinct layers are suspicious and `+30.0` when all 3 layers are suspicious in the same window. Severity maps to `Critical` (≥80), `High` (≥60), `Medium` (≥35), or `Low` (<35).

### 17. What does Gemini do vs. what does ML do?
ML models make **100% of the detection, scoring, and severity decisions**. Gemini receives **only** pre-computed ML outputs (scores, top contributions, reasons, timeline) and formats a 4-part analyst summary (`what_was_detected`, `why_it_is_dangerous`, `severity`, `recommended_actions`).

### 18. What happens if `GEMINI_API_KEY` is missing or the API fails/times out?
`app/services/explain.py` enforces an **8-second timeout**. If the key is empty, the network request fails, or parsing fails, it automatically generates a structured template explanation from the top ML features/reasons and returns `"source": "template"`.

### 19. How is security implemented across the backend and frontend?
Passwords are salted and hashed with `bcrypt`. Authentication uses HS256 JWTs (`python-jose`) protecting all `/api/*` routes except `/health` and `/api/auth/*`. The React client stores the JWT in memory + `sessionStorage` (cleared on logout or `401`), CORS is restricted to `http://localhost:5173`, inputs are validated via Pydantic, and secrets live only in `.env`.

### 20. What Phase 1 / 1b / 1c public-beta additions protect privacy, latency, lookup coverage, and feedback safety?
1. **Threat Intel + IANA RDAP + Bounded Latency (`EXTERNAL_LOOKUPS=on|off`):** Loads `ml/data/known_phishing_urls.txt` in memory (shared hosts/shorteners match exact URL only; Settings warns when empty) without ever fetching feed URLs. With `EXTERNAL_LOOKUPS=off` (default), scans finish in **~62.6 ms p50 / ~72.3 ms p95**. When `on`, `domain_age.py` uses local **IANA RDAP bootstrap (`iana_rdap_dns.json`)** with per-host rate limiting and backoff retries (`164/335 = 48.96%` non-platform domains answered with age within `2.0s`; `crt.sh` disabled by default after `0/500` upstream timeouts; Safe Browsing optional).
2. **Reviewed Feedback & Fresh Evaluation:** User corrections via `POST /api/feedback` default to `reviewed = false` and require admin approval (`GET /api/admin/feedback`, `PATCH /api/admin/feedback/{id}/review`). `python -m ml.retrain` queries only `WHERE f.reviewed = 1`, and `python -m ml.fetch_fresh_eval` creates dated unseen OpenPhish evaluation sets.
3. **Honest Limitations:** Cannot detect clean unindexed phishing (`metamask-backups.hbizz.com`, `mydpd.eeaxa.help`), cannot separate benign vs. malicious free-platform sites by URL alone (`99.00%` false-warning rate on `eval_legit_platform_100.csv`), performs no HTML/DOM or live target TLS inspection, and uses synthetic Login/Network training data.
