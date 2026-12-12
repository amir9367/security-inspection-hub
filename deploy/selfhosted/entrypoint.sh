#!/usr/bin/env bash
set -euo pipefail

SECHUB_MODE="${SECHUB_MODE:-ids}"
SECHUB_ENV="${SECHUB_ENV:-selfhosted}"
SECHUB_IFACE="${SECHUB_IFACE:-eth0}"
SECHUB_NFQUEUE="${SECHUB_NFQUEUE:-0}"
SECHUB_RULES_DIR="${SECHUB_RULES_DIR:-/etc/sechub/rules}"
SECHUB_ENV_FILE="${SECHUB_ENV_FILE:-${SECHUB_RULES_DIR}/environments/${SECHUB_ENV}.yaml}"
SECHUB_FEEDS_FILE="${SECHUB_FEEDS_FILE:-${SECHUB_RULES_DIR}/threat-intel/feeds.yaml}"
SECHUB_SAFELIST_FILE="${SECHUB_SAFELIST_FILE:-${SECHUB_RULES_DIR}/threat-intel/safelist.yaml}"
SECHUB_DATA_DIR="${SECHUB_DATA_DIR:-/var/lib/sechub}"
SECHUB_LOG_DIR="${SECHUB_LOG_DIR:-/var/log/suricata}"
SURICATA_CONFIG="${SURICATA_CONFIG:-/etc/sechub/suricata.yaml}"
TI_SYNC_INTERVAL_SECONDS="${TI_SYNC_INTERVAL_SECONDS:-900}"

ACTIVE_RULES_DIR="${SECHUB_DATA_DIR}/rules"
STAGING_RULES_DIR="${SECHUB_DATA_DIR}/staging-rules"
TI_DIR="${SECHUB_DATA_DIR}/threat-intel"
TI_STAGING_DIR="${SECHUB_DATA_DIR}/staging-ti"

mkdir -p "${ACTIVE_RULES_DIR}" "${STAGING_RULES_DIR}" "${TI_DIR}" "${TI_STAGING_DIR}" "${SECHUB_LOG_DIR}" /var/run/suricata

log() {
  printf '[%s] [sechub] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

compile_gitops_rules() {
  log "Compiling GitOps firewall policies (env=${SECHUB_ENV})..."
  rule-compiler compile \
    --rules-dir "${SECHUB_RULES_DIR}" \
    --env-file "${SECHUB_ENV_FILE}" \
    --out-dir "${STAGING_RULES_DIR}" \
    --strict-warnings

  cp "${STAGING_RULES_DIR}/combined-gitops.rules" "${ACTIVE_RULES_DIR}/combined-gitops.rules"
  cp "${STAGING_RULES_DIR}/compiled-rules.json" "${ACTIVE_RULES_DIR}/compiled-rules.json"
  cp "${STAGING_RULES_DIR}/rule-summary.md" "${ACTIVE_RULES_DIR}/rule-summary.md"
}

sync_threat_intel() {
  local prev_args=()
  if [[ -f "${TI_DIR}/manifest.json" ]]; then
    prev_args=(--previous-manifest "${TI_DIR}/manifest.json")
  fi

  log "Running Threat-Intel blocklist sync (env=${SECHUB_ENV})..."
  # Run from parent of rules dir so relative fixture paths like rules/threat-intel/fixtures/... resolve cleanly
  local work_root
  work_root="$(dirname "${SECHUB_RULES_DIR}")"

  if (cd "${work_root}" && threat-intel sync \
    --feeds "${SECHUB_FEEDS_FILE}" \
    --safelist "${SECHUB_SAFELIST_FILE}" \
    --out-dir "${TI_STAGING_DIR}" \
    --environment "${SECHUB_ENV}" \
    "${prev_args[@]}"); then
    # Verify candidate rules with Suricata before activating
    if suricata -T -c "${SURICATA_CONFIG}" -S "${TI_STAGING_DIR}/threat-intel.rules" >/dev/null 2>&1; then
      cp "${TI_STAGING_DIR}/threat-intel.rules" "${TI_DIR}/threat-intel.rules"
      cp "${TI_STAGING_DIR}/threat-intel.rules" "${ACTIVE_RULES_DIR}/threat-intel.rules"
      cp "${TI_STAGING_DIR}/threat-intel.anfw.json" "${TI_DIR}/threat-intel.anfw.json"
      cp "${TI_STAGING_DIR}/manifest.json" "${TI_DIR}/manifest.json"
      log "Threat-Intel rules verified and activated."
      return 0
    else
      log "ERROR: Candidate threat-intel.rules failed 'suricata -T' validation; keeping previous active bundle."
      return 1
    fi
  else
    log "WARNING: Threat-Intel sync halted (circuit breaker or fetch error); keeping previous active bundle."
    return 1
  fi
}

reload_suricata() {
  if [[ -S /var/run/suricata/suricata-command.socket ]] && command -v suricatasc >/dev/null 2>&1; then
    log "Hot-reloading Suricata ruleset via suricatasc..."
    suricatasc -c reload-rules /var/run/suricata/suricata-command.socket || true
  elif pgrep -x suricata >/dev/null 2>&1; then
    log "Sending USR2 live-reload signal to Suricata..."
    pkill -USR2 -x suricata || true
  fi
}

background_sync_loop() {
  log "Starting background Threat-Intel sync loop (interval=${TI_SYNC_INTERVAL_SECONDS}s)..."
  while true; do
    sleep "${TI_SYNC_INTERVAL_SECONDS}"
    if sync_threat_intel; then
      reload_suricata
    fi
  done
}

# 1. Initial rule compilation & threat-intel sync
compile_gitops_rules
if ! sync_threat_intel; then
  if [[ ! -f "${ACTIVE_RULES_DIR}/threat-intel.rules" ]]; then
    log "FATAL: Initial Threat-Intel sync failed and no prior rule bundle exists."
    exit 2
  fi
fi

# 2. Full Suricata syntax self-test before starting traffic inspection
log "Validating combined Suricata ruleset with 'suricata -T'..."
suricata -T -c "${SURICATA_CONFIG}" -l "${SECHUB_LOG_DIR}"

# 3. Start mode-specific runtime
case "${SECHUB_MODE}" in
  sync-only)
    log "Running in 'sync-only' mode (Suricata daemon disabled; periodic sync active)."
    background_sync_loop
    ;;
  ids)
    log "Starting Suricata in passive IDS mode on interface '${SECHUB_IFACE}'..."
    background_sync_loop &
    exec suricata -c "${SURICATA_CONFIG}" --af-packet="${SECHUB_IFACE}" -l "${SECHUB_LOG_DIR}"
    ;;
  ips)
    log "Starting Suricata in inline IPS mode on NFQUEUE '${SECHUB_NFQUEUE}'..."
    background_sync_loop &
    exec suricata -c "${SURICATA_CONFIG}" -q "${SECHUB_NFQUEUE}" -l "${SECHUB_LOG_DIR}"
    ;;
  *)
    log "ERROR: Unknown SECHUB_MODE='${SECHUB_MODE}'. Expected one of: ids, ips, sync-only."
    exit 1
    ;;
esac
