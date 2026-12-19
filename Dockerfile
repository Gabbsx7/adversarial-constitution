# Keep the builder and runtime on the same musl ABI.
FROM python:3.11-alpine3.25 AS base

LABEL description="Adversarial Constitution Framework — diagnostic testing"

# Pull available security updates even when a base image already exists.
# Native libraries for WeasyPrint; install no OS Python or pip.
RUN apk upgrade --no-cache \
    && apk add --no-cache \
       so:libgobject-2.0.so.0 so:libpango-1.0.so.0 so:libharfbuzz.so.0 \
       so:libharfbuzz-subset.so.0 so:libfontconfig.so.1 so:libpangoft2-1.0.so.0 \
       font-dejavu libstdc++

FROM base AS builder
WORKDIR /build
COPY . .
RUN python -m pip install --no-cache-dir --upgrade pip setuptools 'wheel>=0.46.2' \
    && python -m venv --without-pip /opt/venv \
    && python -m pip --python /opt/venv install --no-cache-dir --only-binary=:all: '.[pdf]' \
    && python -m pip --python /opt/venv check

FROM base AS runtime
# The installed application does not require pip, setuptools or wheel. Do not
# ship packaging tools (including setuptools' vendored dependencies).
RUN python -m pip uninstall --yes setuptools wheel pip \
    && addgroup -g 10001 auditor \
    && adduser -D -u 10001 -G auditor auditor \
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
