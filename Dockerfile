# syntax=docker/dockerfile:1
# VeriBench Subnet — Production Multi-Stage Docker Image (Vite Frontend + Python 3.12 Telemetry Server)
# Deploys 1-click on Render Free Docker (Singapore HTTPS), Cloud Run, Fly.io, or local Docker.

FROM node:22-slim AS frontend-builder
WORKDIR /build/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts ./
COPY frontend/src ./src
RUN npm run build

FROM python:3.12-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    HOST=0.0.0.0 \
    PORT=8765 \
    VERIBENCH_STATIC_DIR=/app/frontend/dist

RUN pip install --no-cache-dir "numpy>=1.24.0" \
    && useradd --create-home --shell /usr/sbin/nologin veribench

COPY pyproject.toml requirements.txt README.md LICENSE ./
COPY veribench ./veribench
COPY scripts ./scripts
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist

RUN chown -R veribench:veribench /app

USER veribench
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import os, urllib.request; port = os.environ.get('PORT', '8765'); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=4).read()"

CMD ["python3", "-m", "veribench.server"]
