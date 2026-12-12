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

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); exit(0 if r.status == 200 else 1)"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
