# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

WORKDIR /build

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt


FROM python:3.12-slim AS runtime

RUN groupadd --system moatline && \
    useradd --system --gid moatline --create-home --home-dir /home/moatline moatline

WORKDIR /app

COPY --from=builder /wheels /wheels
COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r /tmp/requirements.txt && \
    rm -rf /wheels /tmp/requirements.txt && \
    python -m spacy download en_core_web_sm

COPY --chown=moatline:moatline backend ./backend
COPY --chown=moatline:moatline backend/benchmarks/artifacts ./backend/benchmarks/artifacts
COPY --chown=moatline:moatline backend/benchmarks/results ./backend/benchmarks/results
COPY --chown=moatline:moatline moatline.yaml ./

USER moatline

ENV PYTHONPATH=/app/backend \
    PYTHONUNBUFFERED=1 \
    MOATLINE_CONFIG=/app/moatline.yaml

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).read()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
