# Use the same Debian release for the builder and runtime ABI.
FROM python:3.11-slim-trixie AS base

LABEL description="Adversarial Constitution Framework — diagnostic testing"

# Pull available security updates even when a base image already exists.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 \
    && rm -rf /var/lib/apt/lists/*

FROM base AS builder
WORKDIR /build
COPY . .
RUN python -m pip install --no-cache-dir --upgrade pip setuptools 'wheel>=0.46.2' \
    && python -m venv --without-pip /opt/venv \
    && python -m pip --python /opt/venv install --no-cache-dir '.[pdf]' \
    && python -m pip --python /opt/venv check

FROM base AS runtime
# The installed application does not require pip, setuptools or wheel. Do not
# ship packaging tools (including setuptools' vendored dependencies).
RUN python -m pip uninstall --yes setuptools wheel pip \
    && useradd --create-home --uid 10001 auditor \
    && mkdir -p /app/reports /app/constitution/examples \
    && chown auditor:auditor /app/reports /app/constitution/examples
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    LITELLM_TELEMETRY=False \
    LITELLM_LOCAL_MODEL_COST_MAP=True
WORKDIR /app
COPY --chown=auditor:auditor constitution/examples /app/constitution/examples
USER auditor

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "from adversarial.attack_engine import cli_entry" || exit 1

ENTRYPOINT ["python", "-m", "adversarial.attack_engine"]
CMD ["--help"]
