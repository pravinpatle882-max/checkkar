"""Generate realistic synthetic datasets for CyberShield AI Stage 1 models.

Datasets produced in ml/data/:
    1. phishing_urls.csv        (6,000 rows: balanced legitimate vs phishing with overlap & ~4% label noise)
    2. login_events.csv         (4,500 rows: normal vs suspicious logins with overlap & ~3.5% label noise)
    3. network_logs_train.csv   (5,000 rows: multi-window traffic with overlap & ~3.5% label noise)
    4. sample_network_logs.csv  (32 rows: live demo CSV with normal traffic + clear malicious anomalies)

How to replace phishing_urls.csv with a real Kaggle or PhishTank dataset:
    Prepare a CSV with columns `url,label` (label 1 = phishing, 0 = legitimate)
    and run:
        python ml/train_phishing_model.py --data path/to/your_dataset.csv
"""

from __future__ import annotations

import random
import string
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Tuple

import numpy as np
import pandas as pd

DATA_DIR = Path(__file__).resolve().parent / "data"

RNG_SEED = 42


def _rand_token(rng: random.Random, min_len: int, max_len: int, digits_prob: float = 0.3) -> str:
    length = rng.randint(min_len, max_len)
    chars = []
    for _ in range(length):
        if rng.random() < digits_prob:
            chars.append(rng.choice(string.digits))
        else:
            chars.append(rng.choice(string.ascii_lowercase))
    return "".join(chars)


# ---------------------------------------------------------------------------
# 1. Phishing URL Dataset Generator (6,000 rows, overlapping & realistic)
# ---------------------------------------------------------------------------

BENIGN_DOMAINS = [
    "google.com", "github.com", "stackoverflow.com", "microsoft.com", "amazon.com",
    "wikipedia.org", "nytimes.com", "python.org", "mozilla.org", "cloudflare.com",
    "linkedin.com", "netflix.com", "apple.com", "chase.com", "paypal.com",
    "dropbox.com", "slack.com", "zoom.us", "adobe.com", "coursera.org",
    "mit.edu", "stanford.edu", "bbc.co.uk", "stripe.com", "shopify.com",
]

HARD_BENIGN_TLDS = ["io", "co", "net", "org", "app", "dev", "info", "xyz"]
PHISH_BRANDS = ["paypal", "microsoft", "apple", "amazon", "chase", "netflix", "google", "bankofamerica", "dhl", "irs"]
PHISH_KEYWORDS = ["login", "verify", "update", "secure", "account", "signin", "confirm", "billing", "wallet", "unlock"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd"]
RISKY_TLDS = ["xyz", "top", "tk", "ml", "ga", "cf", "work", "click", "buzz", "support", "info", "ru"]
COMMON_TLDS = ["com", "net", "org", "co", "io"]


def _make_legitimate_url(rng: random.Random) -> str:
    roll = rng.random()
    domain = rng.choice(BENIGN_DOMAINS)
    scheme = "https" if rng.random() < 0.90 else "http"

    # Standard clean URLs (~45%)
    if roll < 0.45:
        paths = [
            f"/docs/{_rand_token(rng, 4, 10, 0.05)}/{_rand_token(rng, 5, 12, 0.05)}",
            f"/articles/2026/{rng.randint(1, 12):02d}/{_rand_token(rng, 6, 14, 0.1)}",
            f"/products/{_rand_token(rng, 5, 10, 0.1)}",
            f"/research/paper-{rng.randint(100, 9999)}",
            "",
        ]
        query = f"?ref={_rand_token(rng, 4, 8, 0.2)}&lang=en" if rng.random() < 0.35 else ""
        sub = f"{rng.choice(['www', 'docs', 'blog', 'support'])}" if rng.random() < 0.55 else ""
        host = f"{sub}.{domain}" if sub else domain
        return f"{scheme}://{host}{rng.choice(paths)}{query}"

    # Hard legitimate case A: many digits, UUIDs, tracking params, long queries (~25%)
    if roll < 0.70:
        num1 = "".join(rng.choices(string.digits, k=rng.randint(6, 14)))
        num2 = "".join(rng.choices(string.digits, k=rng.randint(5, 12)))
        hyphen_slug = "-".join([_rand_token(rng, 4, 7, 0.1) for _ in range(rng.randint(3, 5))])
        return (
            f"{scheme}://www.{domain}/orders/{num1}/tracking/{hyphen_slug}"
            f"?session_id={num2}&utm_source=newsletter&item={rng.randint(1000, 99999)}"
        )

    # Hard legitimate case B: real login/account/bank/verify routes on legitimate domains (~18%)
    if roll < 0.88:
        kw = rng.choice(["login", "signin", "account", "verify", "secure", "billing"])
        sub = rng.choice(["accounts", "auth", "secure", "myaccount", "portal"])
        return (
            f"https://{sub}.{domain}/{kw}/v2/step-{rng.randint(1, 3)}"
            f"?redirect_uri=https%3A%2F%2F{domain}%2Fhome&client_id={_rand_token(rng, 8, 12, 0.5)}"
        )

    # Hard legitimate case C: shortener links, hyphens, or non-standard TLDs (~12%)
    if rng.random() < 0.35:
        short = rng.choice(SHORTENERS)
        return f"https://{short}/{_rand_token(rng, 6, 8, 0.4)}"
    custom_domain = f"{_rand_token(rng, 5, 9, 0.1)}-{_rand_token(rng, 4, 8, 0.1)}.{rng.choice(HARD_BENIGN_TLDS)}"
    return f"{scheme}://app.{custom_domain}/dashboard/{rng.randint(100, 9999)}?tab=overview"


def _make_phishing_url(rng: random.Random) -> str:
    roll = rng.random()
    brand = rng.choice(PHISH_BRANDS)
    kw1 = rng.choice(PHISH_KEYWORDS)
    kw2 = rng.choice(PHISH_KEYWORDS)

    # Classic high-signal phishing (~40%): IP host, @ symbol, risky TLD, deep subdomains
    if roll < 0.40:
        sub_roll = rng.random()
        if sub_roll < 0.28:
            ip = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            return f"http://{ip}/{brand}/{kw1}/index.php?token={_rand_token(rng, 10, 18, 0.5)}"
        if sub_roll < 0.50:
            tld = rng.choice(RISKY_TLDS)
            return f"http://{brand}.com@{_rand_token(rng, 7, 14, 0.45)}.{tld}/{kw1}/{kw2}"
        tld = rng.choice(RISKY_TLDS)
        entropy_sub = _rand_token(rng, 10, 18, 0.45)
        return (
            f"http://{brand}-{kw1}.{entropy_sub}.{_rand_token(rng, 5, 8, 0.2)}.{tld}"
            f"/{kw2}.php?id={_rand_token(rng, 12, 20, 0.6)}&cmd=submit"
        )

    # Hard phishing case A: uses HTTPS + .com/.net/.org + brand-hyphen lookalike (~35%)
    if roll < 0.75:
        tld = rng.choice(COMMON_TLDS)
        typo_brand = brand.replace("o", "0").replace("l", "1") if rng.random() < 0.35 else brand
        sep = rng.choice(["-", "."])
        host = f"{typo_brand}{sep}{kw1}-{_rand_token(rng, 3, 6, 0.2)}.{tld}"
        path = f"/{kw2}/case-{rng.randint(10000, 999999)}"
        query = f"?session={_rand_token(rng, 8, 14, 0.5)}" if rng.random() < 0.6 else ""
        return f"https://{host}{path}{query}"

    # Hard phishing case B: shortener or clean-looking HTTPS phishing URL (~25%)
    if rng.random() < 0.35:
        short = rng.choice(SHORTENERS)
        return f"https://{short}/{_rand_token(rng, 5, 8, 0.45)}"
    tld = rng.choice(["com", "net", "co", "xyz", "info"])
    host = f"{_rand_token(rng, 6, 11, 0.25)}.{tld}"
    return f"https://{host}/{brand}/{kw1}?user={rng.randint(1000, 99999)}"


def generate_phishing_dataset(n_per_class: int = 3000, noise_rate: float = 0.04) -> pd.DataFrame:
    rng = random.Random(RNG_SEED)
    records: List[Tuple[str, int]] = []
    for _ in range(n_per_class):
        records.append((_make_legitimate_url(rng), 0))
        records.append((_make_phishing_url(rng), 1))

    rng.shuffle(records)
    df = pd.DataFrame(records, columns=["url", "label"])

    # Inject ~4% realistic label noise (ambiguity / crowd-sourced mislabeling)
    np_rng = np.random.default_rng(RNG_SEED)
    flip_mask = np_rng.random(len(df)) < noise_rate
    df.loc[flip_mask, "label"] = 1 - df.loc[flip_mask, "label"]
    return df


# ---------------------------------------------------------------------------
# 2. Suspicious Login Dataset Generator (4,500 rows, realistic overlap)
# ---------------------------------------------------------------------------

def generate_login_dataset(n_total: int = 4500, anomaly_ratio: float = 0.18, noise_rate: float = 0.035) -> pd.DataFrame:
    np_rng = np.random.default_rng(RNG_SEED + 1)
    n_anom = int(n_total * anomaly_ratio)
    n_norm = n_total - n_anom

    rows = []

    # Normal logins (include realistic hard cases: night owls, occasional typo failures, rare travel)
    for _ in range(n_norm):
        hard = np_rng.random()
        if hard < 0.12:
            # Night-shift / late-night legitimate user
            hour = int(np_rng.integers(0, 6))
        else:
            hour = int(np.clip(np_rng.normal(14, 4.2), 6, 23))

        failed = int(np_rng.choice([0, 0, 0, 0, 1, 1, 2, 3], p=[0.55, 0.15, 0.1, 0.05, 0.08, 0.04, 0.02, 0.01]))
        new_device = int(np_rng.random() < 0.08)
        new_country = int(np_rng.random() < 0.025)
        if new_country:
            distance = float(np.round(np_rng.uniform(350, 2800), 1))
        else:
            distance = float(np.round(np.abs(np_rng.exponential(18.0)), 1))
        freq = float(np.round(np.clip(np_rng.normal(3.2, 1.8), 0.2, 11.0), 2))
        rows.append((hour, failed, new_device, new_country, distance, freq, 0))

    # Suspicious / anomalous logins (brute force, impossible travel, midnight foreign device, subtle attacks)
    for _ in range(n_anom):
        attack_type = np_rng.random()
        if attack_type < 0.35:
            # Brute-force / credential stuffing
            hour = int(np_rng.integers(0, 24))
            failed = int(np_rng.integers(4, 18))
            new_device = int(np_rng.random() < 0.7)
            new_country = int(np_rng.random() < 0.45)
            distance = float(np.round(np_rng.uniform(20, 4500), 1))
            freq = float(np.round(np_rng.uniform(6.0, 28.0), 2))
        elif attack_type < 0.72:
            # Impossible travel / foreign takeover
            hour = int(np_rng.choice([0, 1, 2, 3, 4, 5, 22, 23, 10, 15]))
            failed = int(np_rng.integers(0, 5))
            new_device = 1
            new_country = 1
            distance = float(np.round(np_rng.uniform(1800, 12500), 1))
            freq = float(np.round(np_rng.uniform(1.0, 12.0), 2))
        else:
            # Borderline / subtle suspicious login (overlaps slightly with normal)
            hour = int(np_rng.integers(0, 6))
            failed = int(np_rng.integers(2, 6))
            new_device = 1
            new_country = int(np_rng.random() < 0.5)
            distance = float(np.round(np_rng.uniform(250, 2200), 1))
            freq = float(np.round(np_rng.uniform(4.0, 14.0), 2))

        rows.append((hour, failed, new_device, new_country, distance, freq, 1))

    df = pd.DataFrame(
        rows,
        columns=[
            "hour_of_day",
            "failed_attempts_10m",
            "new_device",
            "new_country",
            "distance_from_usual_km",
            "login_frequency",
            "label",
        ],
    )
    df = df.sample(frac=1.0, random_state=RNG_SEED).reset_index(drop=True)

    # Inject ~3.5% label noise
    flip_mask = np_rng.random(len(df)) < noise_rate
    df.loc[flip_mask, "label"] = 1 - df.loc[flip_mask, "label"]
    return df


# ---------------------------------------------------------------------------
# 3. Network Log Dataset Generator (multi-window batches + sample demo CSV)
# ---------------------------------------------------------------------------

def generate_network_dataset(n_batches: int = 50, flows_per_batch: int = 100, noise_rate: float = 0.035) -> pd.DataFrame:
    rng = random.Random(RNG_SEED + 2)
    np_rng = np.random.default_rng(RNG_SEED + 2)
    base_time = datetime(2026, 12, 10, 9, 0, 0)

    internal_ips = [f"192.168.1.{i}" for i in range(10, 45)]
    server_ips = [f"10.0.0.{i}" for i in range(5, 15)]
    external_ips = [f"203.0.113.{i}" for i in range(10, 40)]

    records = []
    for batch_id in range(n_batches):
        batch_start = base_time + timedelta(minutes=batch_id * 10)

        # ~80 normal flows per batch
        for i in range(flows_per_batch - 20):
            ts = (batch_start + timedelta(seconds=i * 5)).isoformat()
            src_ip = rng.choice(internal_ips)
            dst_ip = rng.choice(server_ips + external_ips)
            dst_port = rng.choices([443, 80, 53, 22, 8080, 5432, 3306, 8000], weights=[35, 20, 15, 8, 8, 5, 5, 4])[0]
            proto = "UDP" if dst_port == 53 else "TCP"

            # Occasional large legitimate backup/download (creates realistic overlap with traffic spikes)
            if rng.random() < 0.07:
                bytes_val = int(np_rng.integers(180000, 950000))
                duration = round(float(np_rng.uniform(4.0, 22.0)), 2)
            else:
                bytes_val = int(np_rng.integers(120, 32000))
                duration = round(float(np_rng.uniform(0.05, 3.5)), 2)

            flags = "ACK" if proto == "UDP" else rng.choices(["ACK", "PSH-ACK", "SYN-ACK", "FIN-ACK", "RST"], weights=[45, 25, 15, 10, 5])[0]
            records.append((batch_id, ts, src_ip, dst_ip, dst_port, proto, bytes_val, duration, flags, 0))

        # ~20 malicious flows per batch across 4 attack patterns
        attacker_scan = f"192.168.1.{rng.randint(100, 140)}"
        attacker_brute = f"198.51.100.{rng.randint(10, 50)}"
        attacker_exfil = rng.choice(internal_ips[:5])
        target_srv = rng.choice(server_ips)

        # (a) Port scan (7 rows)
        scan_ports = rng.sample([21, 22, 23, 25, 80, 110, 139, 443, 445, 1433, 3306, 3389, 5900, 8080, 8443], 7)
        for j, port in enumerate(scan_ports):
            ts = (batch_start + timedelta(seconds=300 + j)).isoformat()
            flags = rng.choice(["SYN", "RST"])
            records.append((batch_id, ts, attacker_scan, target_srv, port, "TCP", rng.randint(44, 120), round(rng.uniform(0.01, 0.08), 3), flags, 1))

        # (b) Repeated connection attempts / brute force (6 rows)
        brute_port = rng.choice([22, 3389, 445])
        for j in range(6):
            ts = (batch_start + timedelta(seconds=350 + j * 2)).isoformat()
            records.append((batch_id, ts, attacker_brute, target_srv, brute_port, "TCP", rng.randint(80, 420), round(rng.uniform(0.05, 0.4), 3), rng.choice(["SYN", "RST", "SYN-ACK"]), 1))

        # (c) Traffic spike / exfiltration (4 rows)
        for j in range(4):
            ts = (batch_start + timedelta(seconds=420 + j * 5)).isoformat()
            bytes_val = int(np_rng.integers(1200000, 15000000))
            duration = round(float(np_rng.uniform(0.4, 3.0)), 2)
            records.append((batch_id, ts, attacker_exfil, rng.choice(external_ips), rng.choice([443, 8443, 4444]), "TCP", bytes_val, duration, "PSH-ACK", 1))

        # (d) Unusual/backdoor port traffic (3 rows)
        for j in range(3):
            ts = (batch_start + timedelta(seconds=470 + j * 4)).isoformat()
            unusual_port = rng.choice([4444, 1337, 31337, 6667, 5555, 23])
            records.append((batch_id, ts, rng.choice(internal_ips), rng.choice(external_ips), unusual_port, "TCP", rng.randint(300, 18000), round(rng.uniform(0.2, 4.5), 2), "PSH-ACK", 1))

    df = pd.DataFrame(
        records,
        columns=["batch_id", "timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "duration", "flags", "label"],
    )

    # Inject ~3.5% label noise
    flip_mask = np_rng.random(len(df)) < noise_rate
    df.loc[flip_mask, "label"] = 1 - df.loc[flip_mask, "label"]
    return df


def generate_sample_network_csv() -> pd.DataFrame:
    """Create a clean, examiner-friendly sample CSV with normal rows and obvious attacks."""
    rows = [
        # Normal traffic
        ("2026-12-10T10:00:01", "192.168.1.10", "10.0.0.5", 443, "TCP", 4250, 0.32, "PSH-ACK"),
        ("2026-12-10T10:00:04", "192.168.1.11", "10.0.0.8", 80, "TCP", 1840, 0.18, "ACK"),
        ("2026-12-10T10:00:07", "192.168.1.12", "10.0.0.2", 53, "UDP", 210, 0.02, "ACK"),
        ("2026-12-10T10:00:11", "192.168.1.14", "10.0.0.5", 443, "TCP", 9120, 0.65, "PSH-ACK"),
        ("2026-12-10T10:00:15", "192.168.1.15", "10.0.0.6", 5432, "TCP", 6400, 0.41, "ACK"),
        ("2026-12-10T10:00:19", "192.168.1.16", "203.0.113.12", 443, "TCP", 15400, 1.12, "FIN-ACK"),
        ("2026-12-10T10:00:22", "192.168.1.10", "10.0.0.2", 53, "UDP", 180, 0.02, "ACK"),
        ("2026-12-10T10:00:26", "192.168.1.18", "10.0.0.9", 8080, "TCP", 3200, 0.27, "PSH-ACK"),
        ("2026-12-10T10:00:30", "192.168.1.19", "10.0.0.5", 443, "TCP", 7850, 0.48, "ACK"),
        ("2026-12-10T10:00:35", "192.168.1.20", "10.0.0.6", 3306, "TCP", 5100, 0.35, "ACK"),
        # Malicious 1: Port scan from 192.168.1.105 against 10.0.0.5
        ("2026-12-10T10:01:01", "192.168.1.105", "10.0.0.5", 21, "TCP", 60, 0.01, "SYN"),
        ("2026-12-10T10:01:02", "192.168.1.105", "10.0.0.5", 22, "TCP", 60, 0.01, "SYN"),
        ("2026-12-10T10:01:03", "192.168.1.105", "10.0.0.5", 23, "TCP", 60, 0.01, "RST"),
        ("2026-12-10T10:01:04", "192.168.1.105", "10.0.0.5", 445, "TCP", 64, 0.01, "SYN"),
        ("2026-12-10T10:01:05", "192.168.1.105", "10.0.0.5", 1433, "TCP", 60, 0.01, "SYN"),
        ("2026-12-10T10:01:06", "192.168.1.105", "10.0.0.5", 3389, "TCP", 64, 0.01, "RST"),
        ("2026-12-10T10:01:07", "192.168.1.105", "10.0.0.5", 5900, "TCP", 60, 0.01, "SYN"),
        # Malicious 2: Repeated SSH brute-force connection attempts from 198.51.100.42
        ("2026-12-10T10:02:01", "198.51.100.42", "10.0.0.5", 22, "TCP", 140, 0.08, "SYN"),
        ("2026-12-10T10:02:02", "198.51.100.42", "10.0.0.5", 22, "TCP", 140, 0.07, "RST"),
        ("2026-12-10T10:02:03", "198.51.100.42", "10.0.0.5", 22, "TCP", 144, 0.09, "SYN"),
        ("2026-12-10T10:02:04", "198.51.100.42", "10.0.0.5", 22, "TCP", 138, 0.06, "RST"),
        ("2026-12-10T10:02:05", "198.51.100.42", "10.0.0.5", 22, "TCP", 142, 0.08, "SYN"),
        ("2026-12-10T10:02:06", "198.51.100.42", "10.0.0.5", 22, "TCP", 140, 0.07, "RST"),
        # Malicious 3: Traffic spike / data exfiltration from 192.168.1.25
        ("2026-12-10T10:03:10", "192.168.1.25", "203.0.113.99", 443, "TCP", 9850000, 1.25, "PSH-ACK"),
        ("2026-12-10T10:03:14", "192.168.1.25", "203.0.113.99", 443, "TCP", 12400000, 1.50, "PSH-ACK"),
        # Malicious 4: Unusual C2 / backdoor ports
        ("2026-12-10T10:04:02", "192.168.1.33", "203.0.113.77", 4444, "TCP", 6200, 1.80, "PSH-ACK"),
        ("2026-12-10T10:04:15", "192.168.1.34", "203.0.113.88", 31337, "TCP", 4800, 1.10, "PSH-ACK"),
        # More normal tail rows
        ("2026-12-10T10:05:00", "192.168.1.12", "10.0.0.8", 80, "TCP", 2400, 0.21, "ACK"),
        ("2026-12-10T10:05:05", "192.168.1.14", "203.0.113.15", 443, "TCP", 11200, 0.85, "FIN-ACK"),
        ("2026-12-10T10:05:10", "192.168.1.17", "10.0.0.2", 53, "UDP", 195, 0.02, "ACK"),
    ]
    return pd.DataFrame(
        rows,
        columns=["timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "duration", "flags"],
    )


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    phishing_df = generate_phishing_dataset()
    phishing_path = DATA_DIR / "phishing_urls.csv"
    phishing_df.to_csv(phishing_path, index=False)

    login_df = generate_login_dataset()
    login_path = DATA_DIR / "login_events.csv"
    login_df.to_csv(login_path, index=False)

    network_df = generate_network_dataset()
    network_path = DATA_DIR / "network_logs_train.csv"
    network_df.to_csv(network_path, index=False)

    sample_net_df = generate_sample_network_csv()
    sample_net_path = DATA_DIR / "sample_network_logs.csv"
    sample_net_df.to_csv(sample_net_path, index=False)

    print(f"Saved {len(phishing_df)} rows -> {phishing_path}")
    print(f"Saved {len(login_df)} rows -> {login_path}")
    print(f"Saved {len(network_df)} rows -> {network_path}")
    print(f"Saved {len(sample_net_df)} rows -> {sample_net_path}")


if __name__ == "__main__":
    main()
