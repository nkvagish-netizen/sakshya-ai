# SAKSHYA AI (साक्ष्य) — FastAPI Backend Production Image
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    VIDEOINTEGRITY_DATA_DIR=/app/data \
    VIDEOINTEGRITY_HOST=0.0.0.0 \
    VIDEOINTEGRITY_PORT=8000

WORKDIR /app

# OpenCV headless minimal OS runtime libraries & curl/python healthcheck support
RUN apt-get update && apt-get install -y --no-install-recommends \
        libglib2.0-0 \
        libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY backend/app ./app

# Non-root execution with persistent data volume ownership
RUN useradd --create-home --uid 10001 sakshya \
    && mkdir -p /app/data/keys /app/data/uploads /app/data/crops /app/data/backups \
    && chown -R sakshya:sakshya /app

USER sakshya

VOLUME ["/app/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

# Single-worker Uvicorn required for in-memory WebSocket / WebRTC / RateLimiter coherence
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
