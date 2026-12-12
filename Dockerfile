# ---------------------------------------------------------------------------
# Stage 1: Build pure-Rust GitOps Rule Compiler & Threat-Intel Engine
# ---------------------------------------------------------------------------
ARG RUST_IMAGE=rust:1-slim-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

FROM ${RUST_IMAGE} AS builder

WORKDIR /build

# Copy workspace manifests first for dependency layer caching
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --workspace \
    && strip target/release/rule-compiler target/release/threat-intel

# ---------------------------------------------------------------------------
# Stage 2: Lean Linux Suricata IPS/IDS + Automated Threat-Intel Runtime
# ---------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    SECHUB_ENV=selfhosted \
    SECHUB_MODE=ids \
    SECHUB_IFACE=eth0 \
    SECHUB_NFQUEUE=0 \
    SECHUB_ENV_FILE=/etc/sechub/rules/environments/selfhosted.yaml \
    SECHUB_RULES_DIR=/etc/sechub/rules \
    SECHUB_FEEDS_FILE=/etc/sechub/rules/threat-intel/feeds.yaml \
    SECHUB_SAFELIST_FILE=/etc/sechub/rules/threat-intel/safelist.yaml \
    SECHUB_DATA_DIR=/var/lib/sechub \
    SECHUB_LOG_DIR=/var/log/suricata \
    TI_SYNC_INTERVAL_SECONDS=900

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        jq \
        nftables \
        procps \
        suricata \
        tini \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p \
        /etc/sechub \
        /var/lib/sechub/rules \
        /var/lib/sechub/threat-intel \
        /var/log/suricata \
        /var/run/suricata

COPY --from=builder /build/target/release/rule-compiler /usr/local/bin/rule-compiler
COPY --from=builder /build/target/release/threat-intel /usr/local/bin/threat-intel

# Bundle default declarative policies & self-hosted Suricata config (override via volume mounts)
COPY rules /etc/sechub/rules
COPY deploy/selfhosted/suricata.yaml /etc/sechub/suricata.yaml
COPY deploy/selfhosted/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/rule-compiler /usr/local/bin/threat-intel

WORKDIR /etc/sechub

VOLUME ["/var/lib/sechub", "/var/log/suricata"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD test -s /var/lib/sechub/rules/combined-gitops.rules \
        && test -s /var/lib/sechub/threat-intel/threat-intel.rules \
        && ( [ "${SECHUB_MODE}" = "sync-only" ] || pgrep -x suricata >/dev/null )

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
