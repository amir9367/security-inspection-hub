# Runbook: Emergency Firewall Rule Rollback

## Trigger Conditions
- Production workload connectivity outage immediately following a GitOps rule deployment.
- Unexpected drop spike alert from CloudWatch alarm `sechub-prod-firewall-drop-spike`.

## Procedure (Target RTO < 5 Minutes)

1. **Identify the offending commit** in `main`:
   ```bash
   git log -n 5 --oneline rules/
   ```
2. **Create an immediate Git revert** (never edit rules manually in the AWS Console—manual edits break audit traceability and trigger drift alarms):
   ```bash
   git revert --no-edit <bad-commit-sha>
   git push origin main
   ```
3. **Verify GitOps validation passes** (`pr-validate.yml` compiles deterministic Suricata bundles and evaluates OPA policies).
4. **Approve expedited production apply** in `.github/workflows/deploy-hub.yml` with on-call SecOps + NetOps break-glass approvers.
5. **Confirm recovery**:
   - Check CloudWatch Log Group `/sec-hub/sechub-prod/firewall/alert` for drop rate normalization.
   - Verify GWLB Suricata appliances pulled the reverted bundle via SSM (`systemctl status sechub-rule-sync.service`).
6. **Post-Incident**: Open a postmortem ticket and add a regression test case to `crates/rule-compiler/src/lib.rs`.
