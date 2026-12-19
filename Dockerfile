FROM python:3.11-slim

LABEL description="Adversarial Constitution Framework — diagnostic testing"

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl libpango-1.0-0 libpangoft2-1.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir '.[pdf]' \
    && useradd --create-home --uid 10001 auditor \
    && mkdir -p /app/reports \
    && chown -R auditor:auditor /app
USER auditor

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "from adversarial.attack_engine import cli_entry" || exit 1

ENTRYPOINT ["python", "-m", "adversarial.attack_engine"]
CMD ["--help"]
