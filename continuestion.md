# Continuation Guide — Centralized Security Inspection Hub

**Project Path:** `D:\A.GH\security-inspection-hub`  
**Last Updated:** 2026-12-12  
**Status:** Initial full-stack implementation complete and verified locally (Rust tests, clippy, fmt, staging/prod rule compilation, and Threat-Intel dry-run passing).

---

## 1. Project Goal & Architectural Summary

Build a **Centralized Security Inspection Hub** for security-heavy / regulated AWS environments that forces **100% of East-West (spoke-to-spoke) and North-South (egress & ingress) traffic** through automated firewall appliances with:
- **Zero-Bypass AWS Network Topology**: Transit Gateway (`default_route_table_association = "disable"`, `default_route_table_propagation = "disable"`), isolated `spoke-rt` (`0.0.0.0/0 -> Inspection VPC`) and `inspection-rt`, Multi-AZ Inspection VPC with **Appliance Mode enabled** for stateful cross-AZ symmetry, local-AZ NAT Gateways for egress, and an IGW Edge Route Table for symmetric inbound inspection.
- **Selectable Inspection Data Plane (`inspection_engine`)**:
  - `anfw` — AWS Network Firewall (strict-order Suricata stateful rule groups + TLS inspection option).
  - `gwlb_suricata` — Gateway Load Balancer + hardened Auto Scaling Group of automated Suricata IPS appliances (GENEVE UDP 6081, IMDSv2 required, encrypted EBS, SSM-only access, zero public SSH, periodic S3 rule sync & hot reload).
  - `dual_layer` *(prod default)* — Both AWS Network Firewall and GWLB Suricata ASG.
- **GitOps Firewall Rule Pipeline (Rust + OPA/Rego + GitHub Actions)**: Declarative YAML policies compiled into deterministic `STRICT_ORDER` Suricata `.rules`, AWS Network Firewall JSON, OPA-ready normalized JSON, and PR diff summaries.
- **Automated Threat-Intelligence Blocklist Service (Rust Lambda / CLI)**: Aggregates Spamhaus DROP, Abuse.ch Feodo/URLhaus, and STIX 2.1 feeds with exact IPv4 CIDR collapsing, anti-lockout safelisting, max-delta circuit-breaker protection, and SHA-256 audited manifests.
- **Compliance Baseline**: Unified Defense-in-Depth aligned to **NIST 800-53 Rev 5**, **PCI-DSS 4.0**, and **SOC 2 / ISO 27001** (KMS CMK with rotation, S3 Object Lock WORM `COMPLIANCE`/`GOVERNANCE`, CloudWatch Alert/Flow/TLS logging, drop-spike alarms, 2-person `CODEOWNERS` approval).

---

## 2. Local Environment & Toolchain Notes (Important!)

- **Rust Toolchain**: `rustc 1.96.0` / `cargo 1.96.0` using **`stable-x86_64-pc-windows-gnu`**.
- **PATH Fix Applied**: Added `C:\Users\Ghafourian\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin` to Windows User `PATH`.
  - *Why GNU instead of MSVC*: Visual Studio C++ Build Tools (`link.exe`) are not installed on this machine; the GNU toolchain compiles and links natively via its bundled MinGW linker.
  - *Important Cargo Dependency Note*: In `Cargo.toml`, `chrono` and `clap` intentionally use `default-features = false` (`chrono`: `std`, `serde`, `now`; `clap`: `std`, `derive`, `help`, `usage`, `error-context`) so neither pulls in `windows-sys` raw-dylib `dlltool.exe` (which requires external GNU `as.exe`). Keep new crates pure-Rust (avoid `windows-sys` raw-dylib / `openssl-sys` / `ring` C-build deps unless MinGW/MSVC build tools are installed).
- **Local CLIs Not Installed Yet**: `terraform`, `tofu`, `opa`, and `conftest` are not installed on this machine; they are configured to run in `.github/workflows/pr-validate.yml` (and core rule guardrails are also enforced natively inside Rust `rule-compiler`).

---

## 3. Complete Repository Inventory

### Rust Workspace (`Cargo.toml`)
| Crate | Path | Responsibility |
| :--- | :--- | :--- |
| `hub-common` | `crates/hub-common/` | `Ipv4Cidr` parsing/overlap/containment, `collapse_cidrs()` sibling & subsumed merging, `normalize_domain()` & `domain_matches_suffix()`, FIPS-180-4 `sha256_hex()`, ANFW JSON export models, Suricata msg escaping |
| `rule-compiler` | `crates/rule-compiler/` | CLI (`validate`, `compile`) — loads env aliases & YAML rules, enforces change tickets (`SEC-`/`CHG-`/`CAB-`), expiry dates, shadow detection, capacity budgets, no `any -> any` allows, logged denies, mandatory terminal default-deny; emits `.rules`, `.anfw.json`, `combined-gitops.rules`, `compiled-rules.json`, `rule-summary.md` |
| `threat-intel` | `crates/threat-intel/` | CLI (`sync`) — parses Spamhaus DROP, plain IP/domain lists, and STIX 2.1 bundles; strips protected CIDRs/domains via `safelist.yaml`; collapses CIDRs; enforces capacity caps & circuit breaker (`min_total_indicators`, `max_surge_percent`, `max_drop_percent`); emits `threat-intel.rules`, `threat-intel.anfw.json`, `manifest.json` |

### Declarative Policies & Fixtures (`rules/`)
- `rules/schema/rule-schema.json` — JSON Schema for `sec-hub.io/v1` firewall policies.
- `rules/environments/staging.yaml` & `rules/environments/prod.yaml` — Environment CIDR alias maps (`$SPOKE_CDE`, `$SPOKE_APP`, `$SPOKE_SHARED`, `$INGRESS_ALB`, etc.).
- `rules/east-west/spoke-segmentation.yaml` — Zero-trust inter-spoke allowlists + explicit SSH block + default-deny (`EW-999`).
- `rules/north-south-egress/egress-controls.yaml` — Approved TLS SNI domains, partner CIDRs, cleartext HTTP block (`EG-004`), default-deny (`EG-999`).
- `rules/north-south-ingress/ingress-controls.yaml` — Inbound Log4Shell JNDI signature block (`IN-001`), approved SNI allowlist (`IN-002`), default-deny (`IN-999`).
- `rules/threat-intel/feeds.yaml` & `rules/threat-intel/safelist.yaml` — Feed registry, circuit-breaker thresholds, and anti-lockout safelist (RFC1918, `169.254.0.0/16`, org CIDRs, `amazonaws.com`, `stripe.com`, etc.).
- `rules/threat-intel/fixtures/` — Offline verification feeds (`spamhaus_drop.txt`, `feodo_c2_ips.txt`, `stix_cisa_iocs.json`, `urlhaus_domains.txt`) containing overlapping CIDRs and intentional poisoned safelisted IOCs for end-to-end testing.

### AWS Terraform Infrastructure (`infra/`)
- `infra/modules/security-logging/` — KMS CMK (with rotation), WORM S3 Object Lock audit bucket (7y lifecycle, TLS-only policy), CloudWatch Alert/Flow/TLS log groups, SNS topic, drop-spike metric filter & alarm.
- `infra/modules/transit-gateway/` — TGW with disabled default association/propagation + `spoke-rt` and `inspection-rt`.
- `infra/modules/inspection-vpc/` — Multi-AZ Inspection VPC (`tgw-attach`, `inspection`, `public-egress` subnets), NAT Gateways, IGW + Edge Route Table, TGW attachment with `appliance_mode_support = "enable"`, VPC Flow Logs.
- `infra/modules/network-firewall/` — AWS Network Firewall, Strict-Order fail-closed policy (`aws:drop_strict`, `aws:alert_strict`), Priority 10 Threat-Intel rule group (`ignore_changes` for out-of-band Lambda updates), Priority 20–40 GitOps rule groups, logging configuration.
- `infra/modules/gwlb-suricata-appliances/` — GWLB, VPC Endpoint Service, per-AZ GWLB Endpoints, hardened AL2023 Launch Template + ASG (IMDSv2 required, KMS-encrypted EBS, SSM-only IAM, zero SSH, `user_data.sh.tftpl` with 5-minute systemd S3 rule sync & Suricata hot reload).
- `infra/modules/spoke-vpc/` — Regulated private spoke VPC (`0.0.0.0/0 -> TGW`, `spoke-rt` association, `inspection-rt` propagation, VPC Flow Logs).
- `infra/modules/threat-intel-automation/` — S3 versioned artifact bucket, SQS DLQ, least-privilege IAM role scoped strictly to the Threat-Intel rule group ARN, Rust `provided.al2023` Lambda, 15-minute EventBridge Scheduler, CloudWatch error alarm.
- `infra/environments/prod/` & `infra/environments/staging/` — Wired root compositions including symmetric per-AZ routes (`tgw_attach_to_inspection`, `public_egress_return_to_inspection`, `igw_edge_to_inspection`) and three regulated spokes (`cde`, `app`, `shared`).

### Policy-as-Code, CI/CD, Scripts & Docs
- `policies/opa/firewall_rules.rego` + `firewall_rules_test.rego`
- `policies/opa/terraform_hub.rego` + `terraform_hub_test.rego`
- `.github/CODEOWNERS`
- `.github/workflows/pr-validate.yml`, `deploy-hub.yml`, `drift-detection.yml`
- `scripts/run-checks.ps1` & `scripts/demo-pipeline.ps1`
- `README.md`, `docs/architecture.md`, `docs/compliance-matrix.md`, `docs/runbooks/emergency-rule-rollback.md`, `docs/runbooks/threat-intel-incident.md`

---

## 4. Verified Commands & Current Passing State

All checks below passed on **2026-12-12**:

```powershell
Set-Location D:\A.GH\security-inspection-hub

# Formatting & Linting (0 warnings)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Unit Tests (12/12 passed: hub-common=5, rule-compiler=5, threat-intel=2)
cargo test --workspace

# Local Validation Harness (staging + prod rules passed with 0 warnings)
.\scripts\run-checks.ps1 -StrictWarnings

# End-to-End Dry-Run Demo (writes compiled rules + threat-intel bundle to dist/)
.\scripts\demo-pipeline.ps1
```

**Verified Demo Output Snapshot (`dist/`):**
- **GitOps Rules (`prod`)**: 3 policy sets compiled into **20 Suricata rules** (`east-west`: 7, `north-south-egress`: 9, `north-south-ingress`: 4), 0 errors, 0 warnings.
- **Threat-Intel Sync (`prod`)**: 4 fixture feeds → **9 collapsed CIDRs + 4 domains = 26 Suricata rules** (`192.0.2.0/25 + 192.0.2.128/25 -> 192.0.2.0/24`, `198.18.10.0/24 + 198.18.11.0/24 -> 198.18.10.0/23`, `185.220.101.42` subsumed into `/24`).
- **Anti-Lockout Safelist Suppressions**: Caught and stripped all **6 poisoned/protected IOCs**:
  1. `10.10.0.0/16` (RFC1918)
  2. `169.254.169.254/32` (AWS IMDSv2)
  3. `198.51.100.12/32` (Org Corporate Egress NAT)
  4. `203.0.113.55/32` (Trusted Clearinghouse Partner)
  5. `sts.us-east-1.amazonaws.com` (AWS Control Plane)
  6. `api.stripe.com` (Approved Payment Processor)

---

## 5. Recommended Next Steps (Where to Continue)

1. **Initialize Git & Push to Remote**:
   - Run `git init`, create initial commit, configure GitHub branch protection on `main`, and map `CODEOWNERS` teams + GitHub Environments (`staging`, `production`) with OIDC IAM roles.
2. **Add Live AWS Lambda Runtime & AWS API Sync (`crates/threat-intel`)**:
   - Add an optional Cargo feature (e.g., `aws-lambda` targeting Linux `x86_64-unknown-linux-musl` in CI) implementing the AWS Lambda Runtime HTTP API, reading `previous-manifest.json` from S3, calling `network-firewall:DescribeRuleGroup` + `UpdateRuleGroup` (optimistic locking with `UpdateToken`), uploading the new bundle/manifest to S3, and publishing SNS alerts on circuit-breaker trips.
3. **Add Local Suricata Syntax Verification & Integration Tests**:
   - Add a Docker-based Suricata dry-run step (`suricata -T`) in CI and locally to validate every generated `.rules` file against the real Suricata engine.
   - Add integration tests in `crates/rule-compiler/tests/` and `crates/threat-intel/tests/` exercising the compiled CLI binaries end-to-end (including circuit-breaker failure exit code `2` and PR validation failure exit code `1`).
4. **Install Optional Local CLIs (`terraform` & `opa`)** *(if running full IaC/Rego checks locally)*:
   - Run `opa test policies/opa/ -v` and `terraform -chdir=infra/environments/prod init -backend=false && terraform validate`.
5. **Production AWS Hardening Enhancements**:
   - Add an ACM Private CA + `aws_networkfirewall_tls_inspection_configuration` submodule for deep outbound/inbound TLS inspection.
   - Add Kinesis Data Firehose / SIEM forwarding module (Splunk / OpenSearch / Microsoft Sentinel) in `infra/modules/security-logging/`.
   - Configure S3 + DynamoDB Terraform remote state backend in `infra/environments/{staging,prod}/main.tf` and replace fixture feed paths in `rules/threat-intel/feeds.yaml` with live HTTPS feed URLs for production.
