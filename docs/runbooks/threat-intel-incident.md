# Runbook: Threat-Intel Circuit Breaker Trip / Poisoned Feed

## Trigger Conditions
- SNS alert from `sechub-prod-security-alerts` or CloudWatch alarm `sechub-prod-threat-intel-sync-errors`.
- Lambda log contains `Threat-Intel sync HALTED: circuit breaker TRIPPED`.

## What Happened Automatically
- The Rust `threat-intel` engine **refused to push** the anomalous feed snapshot to AWS Network Firewall or S3.
- The **last-known-good Threat-Intel Rule Group** remains active in production—no customer traffic was disrupted.

## Investigation & Recovery Steps

1. **Inspect CloudWatch Logs** for `/aws/lambda/sechub-prod-threat-intel-sync` to identify the exact trigger:
   - *Below minimum indicators*: Upstream feed URL is down or returning HTTP 200 empty body.
   - *Anomalous surge (>60%)*: Upstream feed suffered corruption, false-positive blast, or a real global botnet event.
2. **Reproduce locally in dry-run mode**:
   ```powershell
   cargo run -p threat-intel -- sync `
     --feeds rules/threat-intel/feeds.yaml `
     --safelist rules/threat-intel/safelist.yaml `
     --previous-manifest last-good-manifest.json `
     --out-dir dist/triage
   ```
3. **Verify safelist suppressions** in `dist/triage/manifest.json` (`suppressed_by_safelist`). If a legitimate partner IP or domain appeared in a feed, add it to `rules/threat-intel/safelist.yaml` via PR.
4. **If the surge is verified genuine** (e.g., major active C2 campaign):
   - Re-run with `--force-bypass-breaker` under an approved `SEC-###` ticket to establish the new baseline manifest.
5. **If a feed is corrupted/compromised**:
   - Set `enabled: false` for that feed in `rules/threat-intel/feeds.yaml` and merge via GitOps PR.
