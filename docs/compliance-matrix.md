# Regulated Compliance Control Matrix

Maps implemented technical controls across **NIST 800-53 Rev 5**, **PCI-DSS 4.0**, and **SOC 2 / ISO 27001**.

| Security Control Domain | NIST 800-53 Rev 5 | PCI-DSS 4.0 | SOC 2 / ISO 27001 | Implementation in This Repository |
| :--- | :--- | :--- | :--- | :--- |
| **Centralized Boundary Protection & Segmentation** | SC-7, SC-7(5) | Req 1.2.1, 1.3.1, 1.3.2 | CC6.6 / A.13.1 | `infra/modules/transit-gateway`, `inspection-vpc`, `spoke-vpc` (zero direct spoke internet; TGW default RT disabled; Appliance Mode enabled) |
| **Fail-Closed Default Deny** | SC-7(5) | Req 1.2.1 | CC6.6 | `crates/rule-compiler/src/validator.rs`, `policies/opa/firewall_rules.rego`, ANFW `aws:drop_strict` |
| **Change Management & Two-Person Approval** | CM-3, CM-5 | Req 1.2.2, 6.5.1 | CC8.1 / A.12.1.2 | `.github/CODEOWNERS`, mandatory `change_ticket` (`SEC-`/`CHG-`/`CAB-`), GitHub Environment prod approvals |
| **Encrypted Data-in-Transit Enforcement** | SC-8, SC-12 | Req 4.2.1 | CC6.7 | Egress rules block cleartext HTTP (`EG-004`); TLS SNI allowlisting; KMS CMK encryption with rotation (`security-logging`) |
| **Immutable Tamper-Evident Audit Logging** | AU-2, AU-9, AU-11 | Req 10.2, 10.3, 10.5 | CC7.2 / A.12.4 | `infra/modules/security-logging` (S3 Object Lock WORM `COMPLIANCE`, KMS CMK, CloudWatch Alert/Flow/TLS logs, 7-year archive lifecycle) |
| **Automated Threat Detection & IPS** | SI-4 | Req 11.5.1 | CC7.1, CC7.2 | `crates/threat-intel` + `infra/modules/threat-intel-automation` + Suricata IPS signatures (`IN-001`, Threat-Intel SID `9000000+`) |
| **Least-Privilege & Zero Public SSH** | AC-6, CM-7 | Req 1.4.1, 7.2 | CC6.1, CC6.3 | `policies/opa/terraform_hub.rego`, GWLB appliances enforce IMDSv2 + SSM-only (no SSH/public IP), OIDC CI/CD roles |
| **Continuous Drift Detection** | CM-3(4), CA-7 | Req 1.2.7 | CC7.1 | `.github/workflows/drift-detection.yml` (6-hour scheduled `terraform plan -detailed-exitcode`) |
