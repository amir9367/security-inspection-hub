# Centralized Security Inspection Hub

A production-ready **Centralized Security Inspection Hub** for security-heavy and regulated AWS environments. Routes **100% of East-West (spoke-to-spoke) and North-South (egress & ingress) traffic** through automated firewall appliances (**AWS Network Firewall** and/or **Gateway Load Balancer + Automated Suricata IPS Auto Scaling Group**) backed by **Rust-powered GitOps rule pipelines**, **OPA/Rego policy-as-code gates**, and an **automated Threat-Intelligence blocklist service** with anti-lockout safelisting and circuit-breaker protection.

## Key Capabilities

- **Zero-Bypass Hub-and-Spoke Routing (`infra/modules/`)**:
  - AWS Transit Gateway with default route table association/propagation **disabled**.
  - Multi-AZ Inspection VPC with **Appliance Mode enabled** to guarantee symmetric cross-AZ stateful inspection.
  - IGW Edge Route Table for symmetric North-South inbound inspection and local-AZ NAT Gateways for inspected outbound egress.
  - Pluggable inspection engine via `inspection_engine = "anfw" | "gwlb_suricata" | "dual_layer"`.
- **Rust GitOps Firewall Rule Compiler (`crates/rule-compiler`)**:
  - Compiles declarative YAML policies (`rules/`) with environment alias resolution (`$SPOKE_CDE`, `$SPOKE_APP`, etc.) into strict-order **Suricata `.rules`**, **AWS Network Firewall JSON**, and **OPA-ready normalized JSON**.
  - Enforces regulated guardrails at PR time: blocks `any -> any` allows, enforces change tickets (`SEC-###`/`CHG-###`/`CAB-###`), checks rule expiry (`expires_at`), detects shadowed rules, enforces terminal default-deny, and validates ANFW capacity budgets.
- **Rust Automated Threat-Intelligence Blocklist Engine (`crates/threat-intel`)**:
  - Aggregates multi-format feeds (**Spamhaus DROP**, **Abuse.ch Feodo C2 / URLhaus**, **STIX 2.1 bundles**).
  - Performs exact IPv4 **CIDR collapsing/aggregation** (`crates/hub-common`) to stay within firewall capacity limits.
  - **Anti-Lockout Safelist (`rules/threat-intel/safelist.yaml`)**: Automatically strips any IOC overlapping RFC1918, AWS IMDS (`169.254.169.254`), org CIDRs, or protected domains (`amazonaws.com`, payment processors).
  - **Circuit Breaker**: Halts automated updates if an upstream feed drops below minimum indicators or experiences an anomalous surge/drop, preserving the last-known-good rule group.
- **Immutable Audit & Compliance (`infra/modules/security-logging`, `policies/opa/`)**:
  - Customer-managed KMS CMK with rotation, S3 Object Lock (WORM `COMPLIANCE`/`GOVERNANCE`), CloudWatch Log Groups (Alert, Flow, TLS), drop-spike alarms, and OPA Rego policies for both firewall rules and Terraform plans.

## Quick Start (Local Rust Verification & Dry-Run)

```powershell
# 1. Run all Rust unit tests & validate staging + prod policies
.\scripts\run-checks.ps1 -StrictWarnings

# 2. Run full end-to-end local dry-run (compiles rules + ingests threat-intel fixtures into dist/)
.\scripts\demo-pipeline.ps1
```

## Documentation

- [Architecture & Packet Walkthroughs](docs/architecture.md)
- [Compliance Control Matrix (NIST 800-53 / PCI-DSS 4.0 / SOC 2)](docs/compliance-matrix.md)
- [Runbook: Emergency Firewall Rule Rollback](docs/runbooks/emergency-rule-rollback.md)
- [Runbook: Threat-Intel Circuit Breaker & Poisoned Feed Response](docs/runbooks/threat-intel-incident.md)
