"""Benchmark p50 and p95 URL scan latency with EXTERNAL_LOOKUPS=off vs EXTERNAL_LOOKUPS=on."""

from __future__ import annotations

import os
import statistics
import sys
import time
from pathlib import Path

import joblib

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings
from app.database import SessionLocal, init_db
from app.models import DomainIntelCache
from app.services.model_loader import resolve_model_path
from app.services.url_service import predict_url_with_bundle

MODEL_PATH = resolve_model_path("phishing_url")

BENCHMARK_URLS = [
    "https://www.google.com/search?q=cybersecurity",
    "https://github.com/login",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://en.wikipedia.org/wiki/Transport_Layer_Security",
    "https://www.wikipedia.org/wiki/Phishing",
    "https://www.reddit.com/r/netsec/",
    "https://stackoverflow.com/questions/tagged/fastapi",
    "https://www.cloudflare.com/learning/security/what-is-phishing/",
    "https://developer.mozilla.org/en-US/docs/Web/Security",
    "https://www.python.org/downloads/",
    "https://pypi.org/project/scikit-learn/",
    "https://fastapi.tiangolo.com/tutorial/",
    "https://react.dev/learn",
    "https://tailwindcss.com/docs/installation",
    "https://www.npmjs.com/package/recharts",
    "https://www.apache.org/licenses/",
    "https://www.debian.org/security/",
    "https://www.kernel.org/doc/html/latest/",
    "https://www.gnu.org/software/bash/",
    "https://www.postgresql.org/docs/",
]


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def run_benchmark(mode: str, bundle: dict) -> dict:
    os.environ["EXTERNAL_LOOKUPS"] = mode
    get_settings.cache_clear()
    db = SessionLocal()
    try:
        if mode == "on":
            # Clear cached intel for benchmark domains so cold parallel external latency is honestly measured
            db.query(DomainIntelCache).delete()
            db.commit()

        # Warm up ML feature cache / imports once before timing
        _ = predict_url_with_bundle("https://example.org/", bundle, db=db, allow_external=False)

        timings_ms: list[float] = []
        ext_hits = 0
        for u in BENCHMARK_URLS:
            t0 = time.perf_counter()
            res = predict_url_with_bundle(u, bundle, db=db, allow_external=True)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            timings_ms.append(elapsed_ms)
            if any(ds in res["data_sources"] for ds in ("RDAP", "crt.sh", "Safe Browsing")):
                ext_hits += 1

        p50 = round(statistics.median(timings_ms), 2)
        p95 = round(_percentile(timings_ms, 95), 2)
        print(
            f"[EXTERNAL_LOOKUPS={mode:3s}] n={len(timings_ms)} | p50={p50:7.2f} ms | "
            f"p95={p95:7.2f} ms | min={min(timings_ms):6.2f} ms | max={max(timings_ms):7.2f} ms | ext_hits={ext_hits}"
        )
        return {"mode": mode, "p50_ms": p50, "p95_ms": p95, "max_ms": round(max(timings_ms), 2), "ext_hits": ext_hits}
    finally:
        db.close()


def main() -> None:
    init_db()
    bundle = joblib.load(MODEL_PATH)
    run_benchmark("off", bundle)
    run_benchmark("on", bundle)
    os.environ["EXTERNAL_LOOKUPS"] = "off"
    get_settings.cache_clear()


if __name__ == "__main__":
    main()
