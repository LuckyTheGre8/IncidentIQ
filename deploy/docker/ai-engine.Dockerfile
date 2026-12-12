# syntax=docker/dockerfile:1.7

FROM python:3.12.10-slim-bookworm AS builder
WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY ai-engine/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip==25.0.1 && \
    pip install --no-cache-dir -r requirements.txt

FROM python:3.12.10-slim-bookworm AS runtime
WORKDIR /app

RUN groupadd --gid 65532 incidentiq && \
    useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin incidentiq

COPY --from=builder /opt/venv /opt/venv
COPY ai-engine/app /app/app

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AI_ENGINE_HOST=0.0.0.0 \
    AI_ENGINE_PORT=8000

USER 65532:65532
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
