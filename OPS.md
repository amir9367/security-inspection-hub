# Operations Guide — Self-Hosted Linux Server Deployment (`OPS.md`)

This guide explains how to build, run, monitor, and maintain the **Centralized Security Inspection Hub** on **any non-AWS Linux server** (VPS, bare-metal, or on-premises gateway) using Docker and Suricata.

> **Note:** The `infra/` Terraform directory is strictly for AWS deployments. On a non-AWS server, you run the **Rust Rule Compiler**, **Rust Threat-Intel Sync Engine**, and **Suricata IDS/IPS** directly via [Dockerfile](Dockerfile) and [docker-compose.yml](docker-compose.yml).

---

## 1. Prerequisites

- **OS**: Linux server (Ubuntu 22.04/24.04, Debian 12, Rocky/AlmaLinux 9, etc.)
- **Docker Engine** 24+ and **Docker Compose** v2 (`docker compose version`)
- **Kernel support**: `af_packet` (for passive IDS mode) or `nfnetlink_queue` + `nftables` (for inline IPS blocking mode)
- **Resources**: 2+ vCPUs, 2+ GB RAM recommended for Suricata stream reassembly

---

## 2. Quick Start (Safe Passive IDS Mode)

Start in **IDS mode** first (`SECHUB_MODE=ids`) so Suricata inspects traffic and logs alerts **without dropping any packets** while you verify your CIDRs and rules.

### 2.1 Clone and configure your network CIDRs

```bash
git clone https://github.com/amir9367/security-inspection-hub.git
cd security-inspection-hub

# Find your primary network interface name (e.g., eth0, ens3, enp1s0)
ip -br link show
```

Edit [rules/environments/selfhosted.yaml](rules/environments/selfhosted.yaml) so the CIDR aliases (`SPOKE_SUPERNET`, `SPOKE_APP`, `INGRESS_ALB`, etc.) match your server/LAN/WireGuard subnets.

Also review [rules/threat-intel/safelist.yaml](rules/threat-intel/safelist.yaml) and add:
- Your server's public IP (`/32`)
- Your admin/SSH jump-host IP (`/32`)
- Any critical upstream APIs or DNS resolvers you must never block

### 2.2 Launch (3 options — choose what fits your server)

#### Option A: Pull prebuilt image from GitHub Container Registry (Recommended — no Docker Hub needed)

GitHub Actions automatically builds, runs `suricata -T`, and publishes the image to `ghcr.io`:

```bash
# Replace eth0 with your server's actual interface name from `ip -br link show`
SECHUB_MODE=ids SECHUB_IFACE=eth0 docker compose pull
SECHUB_MODE=ids SECHUB_IFACE=eth0 docker compose up -d
```

> **Note:** If the GHCR package is still private on GitHub, either set the package visibility to **Public** under your GitHub repo -> **Packages** -> `security-inspection-hub` -> **Package settings**, or log in once with `echo "$GITHUB_TOKEN" | docker login ghcr.io -u <username> --password-stdin`.

#### Option B: Build locally on the server (including Docker Hub mirror support)

```bash
# Standard Docker Hub build
SECHUB_MODE=ids SECHUB_IFACE=eth0 docker compose up -d --build
```

If your server receives **`403 Forbidden`** from `registry-1.docker.io` (geo-restricted / rate-limited Docker Hub), override `RUST_IMAGE` and `RUNTIME_IMAGE` with any accessible registry mirror:

```bash
RUST_IMAGE=docker.arvancloud.ir/rust:1-slim-bookworm \
RUNTIME_IMAGE=docker.arvancloud.ir/debian:bookworm-slim \
SECHUB_MODE=ids SECHUB_IFACE=eth0 \
docker compose up -d --build
```

#### Option C: Native Linux install (Zero Docker required — Ubuntu/Debian)

If you prefer not to use Docker at all, run the native `systemd` installer:

```bash
sudo SECHUB_MODE=ids SECHUB_IFACE=eth0 ./deploy/selfhosted/install-native.sh
journalctl -u sechub-inspection -f
```

### 2.3 Verify startup and rule compilation

```bash
# Watch startup logs (rule compilation, Threat-Intel sync, and `suricata -T` self-test)
docker compose logs -f inspection-hub

# Check container health status
docker compose ps

# Inspect compiled rule summary and Threat-Intel manifest
docker compose exec inspection-hub cat /var/lib/sechub/rules/rule-summary.md
docker compose exec inspection-hub cat /var/lib/sechub/threat-intel/manifest.json | jq .
```

---

## 3. Operating Modes

Set `SECHUB_MODE` via environment variable or a `.env` file alongside [docker-compose.yml](docker-compose.yml):

| Mode | `SECHUB_MODE` | Behavior | Best For |
| :--- | :--- | :--- | :--- |
| **Passive IDS** *(default)* | `ids` | Sniffs traffic on `SECHUB_IFACE` via `AF_PACKET`; logs all matches to `eve.json` without blocking | Initial rollout, audit visibility, zero lockout risk |
| **Inline IPS (Blocking)** | `ips` | Attaches to Linux `NFQUEUE` (`SECHUB_NFQUEUE=0`); actively drops/rejects malicious or unapproved traffic | Production host protection or Linux router/VPN gateway |
| **Rule & TI Sync Only** | `sync-only` | Compiles YAML rules and runs periodic Threat-Intel sync into `/var/lib/sechub` without starting Suricata | Feeding an external host-installed Suricata or CI artifact server |

Example `.env` file:

```dotenv
SECHUB_MODE=ids
SECHUB_ENV=selfhosted
SECHUB_IFACE=eth0
SECHUB_NFQUEUE=0
TI_SYNC_INTERVAL_SECONDS=900
```

---

## 4. Enabling Inline IPS Blocking (`NFQUEUE` + `nftables`)

> **WARNING — Anti-Lockout First:** Always exempt your SSH management port (or admin IP) in `nftables` **before** queuing traffic to `NFQUEUE`, and keep `bypass` enabled on the `queue` rule so traffic fails open if the container is stopped for maintenance (remove `bypass` only if you intentionally require hard fail-closed behavior).

### 4.1 Switch container to IPS mode

```bash
SECHUB_MODE=ips SECHUB_NFQUEUE=0 docker compose up -d
```

### 4.2 Route traffic into Suricata via `nftables` (Host Protection)

```bash
sudo nft -f - <<'EOF'
table inet sechub_ips {
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "lo" accept
    ct state established,related accept
    # Anti-lockout: always allow SSH management (restrict to your admin IP in production!)
    tcp dport 22 accept
    queue num 0 bypass
  }

  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    ct state established,related accept
    queue num 0 bypass
  }

  chain forward {
    type filter hook forward priority 0; policy accept;
    queue num 0 bypass
  }
}
EOF
```

For a **Centralized Gateway / WireGuard Hub** (Mode B), enable IP forwarding (`sudo sysctl -w net.ipv4.ip_forward=1`) and queue traffic strictly in the `forward` chain so all east-west spoke traffic and egress traffic passes through Suricata.

### 4.3 Emergency disable of inline IPS rules

```bash
sudo nft delete table inet sechub_ips
```

---

## 5. Day-2 Operations & Monitoring

### 5.1 Live alert and drop monitoring (`eve.json`)

```bash
# Stream live alerts
docker compose exec inspection-hub sh -c \
  "tail -f /var/log/suricata/eve.json | jq -c 'select(.event_type==\"alert\") | {ts:.timestamp, src:.src_ip, dst:.dest_ip, dport:.dest_port, sig:.alert.signature, action:.alert.action}'"

# Stream live dropped packets (IPS mode)
docker compose exec inspection-hub sh -c \
  "tail -f /var/log/suricata/eve.json | jq -c 'select(.event_type==\"drop\") | {ts:.timestamp, src:.src_ip, dst:.dest_ip, dport:.dest_port}'"

# View fast.log summary
docker compose exec inspection-hub tail -n 50 /var/log/suricata/fast.log
```

### 5.2 Updating firewall rules (GitOps workflow)

Because `./rules` is bind-mounted read-only into `/etc/sechub/rules`:

1. Pull your reviewed policy changes (`git pull origin main`).
2. Recompile & hot-reload with zero container downtime:

```bash
# Validate & compile updated rules into staging
docker compose exec inspection-hub rule-compiler compile \
  --rules-dir /etc/sechub/rules \
  --env-file /etc/sechub/rules/environments/selfhosted.yaml \
  --out-dir /var/lib/sechub/staging-rules \
  --strict-warnings

# Test candidate rules with Suricata before activating
docker compose exec inspection-hub suricata -T \
  -c /etc/sechub/suricata.yaml \
  -S /var/lib/sechub/staging-rules/combined-gitops.rules

# Activate and live-reload Suricata
docker compose exec inspection-hub sh -c '
  cp /var/lib/sechub/staging-rules/combined-gitops.rules /var/lib/sechub/rules/combined-gitops.rules &&
  suricatasc -c reload-rules /var/run/suricata/suricata-command.socket
'
```

### 5.3 Configuring live Threat-Intel feeds

By default, [rules/threat-intel/feeds.yaml](rules/threat-intel/feeds.yaml) points to offline verification fixtures in `rules/threat-intel/fixtures/`. To pull live feeds on your server:

1. Replace fixture paths in `feeds.yaml` with live HTTPS URLs (e.g., Spamhaus DROP `https://www.spamhaus.org/drop/drop.txt`, Abuse.ch Feodo Tracker, URLhaus, or your internal STIX/TAXII feed).
2. Ensure the container has outbound HTTPS access to those feed endpoints.
3. The entrypoint automatically syncs every `TI_SYNC_INTERVAL_SECONDS` (default `900`s = 15 min), runs the anti-lockout safelist + circuit breaker against the previous `manifest.json`, validates with `suricata -T`, and hot-reloads Suricata.

To trigger an on-demand sync manually:

```bash
docker compose exec inspection-hub threat-intel sync \
  --feeds /etc/sechub/rules/threat-intel/feeds.yaml \
  --safelist /etc/sechub/rules/threat-intel/safelist.yaml \
  --previous-manifest /var/lib/sechub/threat-intel/manifest.json \
  --out-dir /var/lib/sechub/staging-ti \
  --environment selfhosted \
  --json-output
```

If the circuit breaker trips (exit code `2`), the active Suricata ruleset is **preserved unchanged**. See [docs/runbooks/threat-intel-incident.md](docs/runbooks/threat-intel-incident.md) for investigation and manual override (`--force-bypass-breaker`) procedures.

---

## 6. Log Rotation & Maintenance

`eve.json` can grow quickly on busy servers. Add a host-level `logrotate` policy (or mount a host directory `./logs:/var/log/suricata`) and signal Suricata (`HUP`) after rotation:

```bash
# Reopen Suricata log files after rotating eve.json
docker compose exec inspection-hub pkill -HUP -x suricata
```

### Rebuilding after code upgrades

```bash
git pull origin main
docker compose up -d --build
```

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Container exits immediately with `AF_PACKET` error | Wrong `SECHUB_IFACE` name | Run `ip -br link show` on host and set `SECHUB_IFACE=<iface>` |
| `rule-compiler` fails on startup | Invalid YAML, expired rule, missing ticket, or `STRICT_ORDER` violation | Check `docker compose logs inspection-hub` and fix the reported rule |
| Threat-Intel sync logs `circuit breaker TRIPPED` | Upstream feed returned empty/corrupt data or massive surge/drop | Verify upstream feed URLs; inspect `/var/lib/sechub/threat-intel/manifest.json` |
| Healthcheck `unhealthy` | Suricata crashed or initial rules failed validation | Inspect `docker compose logs inspection-hub` and `/var/log/suricata/suricata.log` |
| Locked out of server in `ips` mode | Missing SSH exemption in `nftables` | Console into server and run `sudo nft delete table inet sechub_ips` |
