#!/usr/bin/env bash
set -euo pipefail

# Native Linux Installer (Zero Docker Required) for Ubuntu / Debian servers.
# Installs Suricata, builds Rust rule-compiler + threat-intel, validates rules,
# and registers a systemd service running the inspection hub in IDS or IPS mode.

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo ./deploy/selfhosted/install-native.sh)"
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SECHUB_MODE="${SECHUB_MODE:-ids}"
SECHUB_IFACE="${SECHUB_IFACE:-eth0}"
SECHUB_ENV="${SECHUB_ENV:-selfhosted}"
SECHUB_NFQUEUE="${SECHUB_NFQUEUE:-0}"

echo "=== [1/5] Installing Suricata & build prerequisites ==="
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  build-essential \
  ca-certificates \
  curl \
  jq \
  nftables \
  procps \
  suricata

if ! command -v cargo >/dev/null 2>&1; then
  echo "=== [2/5] Installing Rust toolchain (rustup) ==="
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  export PATH="${HOME}/.cargo/bin:${PATH}"
else
  echo "=== [2/5] Rust toolchain already installed ($(cargo --version)) ==="
fi

echo "=== [3/5] Building rule-compiler and threat-intel release binaries ==="
cd "${REPO_ROOT}"
cargo build --release --workspace
install -m 0755 target/release/rule-compiler /usr/local/bin/rule-compiler
install -m 0755 target/release/threat-intel /usr/local/bin/threat-intel

echo "=== [4/5] Installing configuration, rules, and entrypoint ==="
mkdir -p /etc/sechub /var/lib/sechub/rules /var/lib/sechub/threat-intel /var/log/suricata /var/run/suricata
cp -r "${REPO_ROOT}/rules" /etc/sechub/
install -m 0644 "${REPO_ROOT}/deploy/selfhosted/suricata.yaml" /etc/sechub/suricata.yaml
sed 's/\r$//' "${REPO_ROOT}/deploy/selfhosted/entrypoint.sh" > /usr/local/bin/sechub-entrypoint.sh
chmod 0755 /usr/local/bin/sechub-entrypoint.sh

cat <<EOF > /etc/sechub/sechub.env
SECHUB_MODE=${SECHUB_MODE}
SECHUB_ENV=${SECHUB_ENV}
SECHUB_IFACE=${SECHUB_IFACE}
SECHUB_NFQUEUE=${SECHUB_NFQUEUE}
SECHUB_RULES_DIR=/etc/sechub/rules
SECHUB_ENV_FILE=/etc/sechub/rules/environments/${SECHUB_ENV}.yaml
SECHUB_FEEDS_FILE=/etc/sechub/rules/threat-intel/feeds.yaml
SECHUB_SAFELIST_FILE=/etc/sechub/rules/threat-intel/safelist.yaml
SECHUB_DATA_DIR=/var/lib/sechub
SECHUB_LOG_DIR=/var/log/suricata
SURICATA_CONFIG=/etc/sechub/suricata.yaml
TI_SYNC_INTERVAL_SECONDS=900
EOF

echo "=== [5/5] Enabling systemd service (sechub-inspection.service) ==="
# Stop stock suricata service if enabled so it does not conflict
systemctl disable --now suricata.service 2>/dev/null || true

cat <<'EOF' > /etc/systemd/system/sechub-inspection.service
[Unit]
Description=Centralized Security Inspection Hub (Suricata + Threat-Intel Sync)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/sechub/sechub.env
WorkingDirectory=/etc/sechub
ExecStart=/usr/local/bin/sechub-entrypoint.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now sechub-inspection.service
systemctl status --no-pager sechub-inspection.service || true

echo ""
echo "Installed! View logs with: journalctl -u sechub-inspection -f"
echo "View alerts with:          tail -f /var/log/suricata/eve.json | jq 'select(.event_type==\"alert\")'"
