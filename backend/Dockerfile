FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create unprivileged runtime user
RUN groupadd --gid 10001 cybershield \
    && useradd --uid 10001 --gid cybershield --shell /usr/sbin/nologin --create-home cybershield

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend code, Alembic migrations, ML feature extractor, metrics, and runtime model/feed files only
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
COPY ml/__init__.py ml/feature_extractors.py ./ml/
COPY ml/models ./ml/models
COPY ml/metrics ./ml/metrics
COPY ml/data/trusted_domains.txt ml/data/known_phishing_urls.txt ml/data/iana_rdap_dns.json ./ml/data/

RUN chown -R cybershield:cybershield /app

USER cybershield

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import os, urllib.request; p = os.environ.get('PORT', '8000'); r = urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3); exit(0 if r.status == 200 else 1)"

CMD ["sh", "-c", "python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers"]
