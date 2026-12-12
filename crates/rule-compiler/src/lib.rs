pub mod compiler;
pub mod model;
pub mod validator;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::NaiveDate;

    use crate::compiler::compile_policies;
    use crate::model::{
        DiagnosticLevel, Direction, EnvironmentConfig, FirewallRule, PolicyFile, Protocol,
        RuleAction, RuleMetadata,
    };
    use crate::validator::{validate_policy, validate_policy_bundle};

    fn sample_env() -> EnvironmentConfig {
        let mut aliases = BTreeMap::new();
        aliases.insert("SPOKE_APP".to_string(), "10.20.0.0/16".to_string());
        aliases.insert("SPOKE_CDE".to_string(), "10.10.0.0/16".to_string());
        EnvironmentConfig {
            environment: "prod".to_string(),
            aliases,
        }
    }

    fn base_metadata(ticket: &str) -> RuleMetadata {
        RuleMetadata {
            change_ticket: ticket.to_string(),
            owner: "security-team".to_string(),
            justification: "Approved regulated service communication path".to_string(),
            compliance_controls: vec!["NIST-SC-7".to_string()],
            expires_at: None,
        }
    }

    fn default_deny_rule() -> FirewallRule {
        FirewallRule {
            id: "EW-999".to_string(),
            action: RuleAction::Drop,
            protocol: Protocol::Ip,
            source: "any".to_string(),
            source_port: "any".to_string(),
            destination: "any".to_string(),
            destination_port: "any".to_string(),
            tls_sni: vec![],
            http_host: vec![],
            log: true,
            suricata_options: vec![],
            metadata: base_metadata("SEC-1000"),
        }
    }

    fn sample_policy(rules: Vec<FirewallRule>) -> PolicyFile {
        PolicyFile {
            api_version: "sec-hub.io/v1".to_string(),
            policy_set: "east-west-test".to_string(),
            description: "Unit test policy set".to_string(),
            direction: Direction::EastWest,
            sid_namespace_base: 1_000_000,
            capacity_budget: 50,
            rules,
        }
    }

    #[test]
    fn compiles_valid_policy_deterministically() {
        let env = sample_env();
        let policy = sample_policy(vec![
            FirewallRule {
                id: "EW-001".to_string(),
                action: RuleAction::Pass,
                protocol: Protocol::Tls,
                source: "$SPOKE_APP".to_string(),
                source_port: "any".to_string(),
                destination: "$SPOKE_CDE".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec![
                    "payments.cde.internal".to_string(),
                    "vault.cde.internal".to_string(),
                ],
                http_host: vec![],
                log: true,
                suricata_options: vec![],
                metadata: base_metadata("SEC-1001"),
            },
            default_deny_rule(),
        ]);

        let date = NaiveDate::from_ymd_opt(2026, 12, 12).unwrap();
        let res1 = compile_policies(std::slice::from_ref(&policy), &env, date, true).unwrap();
        let res2 = compile_policies(&[policy], &env, date, true).unwrap();

        assert_eq!(res1.policies[0].emitted_rule_count, 3);
        assert_eq!(res1.policies[0].sha256, res2.policies[0].sha256);
        assert!(res1.policies[0].suricata_rules.contains("sid:1000001;"));
        assert!(res1.policies[0].suricata_rules.contains("sid:1000002;"));
        assert!(res1.policies[0].suricata_rules.contains("sid:1000003;"));
        assert!(res1.policies[0]
            .suricata_rules
            .contains("10.20.0.0/16 any -> 10.10.0.0/16 443"));
        assert!(res1.policies[0]
            .suricata_rules
            .contains("tls.sni; dotprefix; content:\".payments.cde.internal\"; endswith; nocase"));
    }

    #[test]
    fn blocks_any_to_any_allow_rule() {
        let env = sample_env();
        let policy = sample_policy(vec![
            FirewallRule {
                id: "EW-010".to_string(),
                action: RuleAction::Pass,
                protocol: Protocol::Tcp,
                source: "any".to_string(),
                source_port: "any".to_string(),
                destination: "any".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec![],
                http_host: vec![],
                log: true,
                suricata_options: vec![],
                metadata: base_metadata("SEC-1010"),
            },
            default_deny_rule(),
        ]);

        let diags = validate_policy(
            &policy,
            &env,
            NaiveDate::from_ymd_opt(2026, 12, 12).unwrap(),
        );
        assert!(diags.iter().any(|d| d.code == "FORBIDDEN_ANY_TO_ANY_ALLOW"));
    }

    #[test]
    fn requires_terminal_default_deny() {
        let env = sample_env();
        let policy = sample_policy(vec![FirewallRule {
            id: "EW-001".to_string(),
            action: RuleAction::Pass,
            protocol: Protocol::Tcp,
            source: "$SPOKE_APP".to_string(),
            source_port: "any".to_string(),
            destination: "$SPOKE_CDE".to_string(),
            destination_port: "443".to_string(),
            tls_sni: vec![],
            http_host: vec![],
            log: true,
            suricata_options: vec![],
            metadata: base_metadata("SEC-1001"),
        }]);

        let diags = validate_policy(
            &policy,
            &env,
            NaiveDate::from_ymd_opt(2026, 12, 12).unwrap(),
        );
        assert!(diags
            .iter()
            .any(|d| d.code == "MISSING_TERMINAL_DEFAULT_DENY"));
    }

    #[test]
    fn detects_expired_and_unlogged_and_shadowed_rules() {
        let env = sample_env();
        let mut expired_meta = base_metadata("CHG-2001");
        expired_meta.expires_at = Some("2025-01-01".to_string());

        let policy = sample_policy(vec![
            FirewallRule {
                id: "EW-001".to_string(),
                action: RuleAction::Pass,
                protocol: Protocol::Tcp,
                source: "$SPOKE_APP".to_string(),
                source_port: "any".to_string(),
                destination: "$SPOKE_CDE".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec![],
                http_host: vec![],
                log: true,
                suricata_options: vec![],
                metadata: base_metadata("SEC-1001"),
            },
            FirewallRule {
                id: "EW-002".to_string(),
                action: RuleAction::Drop,
                protocol: Protocol::Tls,
                source: "$SPOKE_APP".to_string(),
                source_port: "any".to_string(),
                destination: "$SPOKE_CDE".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec![],
                http_host: vec![],
                log: false,
                suricata_options: vec![],
                metadata: expired_meta,
            },
            default_deny_rule(),
        ]);

        let diags = validate_policy(
            &policy,
            &env,
            NaiveDate::from_ymd_opt(2026, 12, 12).unwrap(),
        );
        assert!(diags.iter().any(|d| d.code == "EXPIRED_RULE"));
        assert!(diags.iter().any(|d| d.code == "UNLOGGED_DENY_RULE"));
        assert!(diags
            .iter()
            .any(|d| d.code == "SHADOWED_RULE" && d.level == DiagnosticLevel::Warning));
    }

    #[test]
    fn enforces_capacity_budget() {
        let env = sample_env();
        let mut policy = sample_policy(vec![
            FirewallRule {
                id: "EW-001".to_string(),
                action: RuleAction::Pass,
                protocol: Protocol::Tls,
                source: "$SPOKE_APP".to_string(),
                source_port: "any".to_string(),
                destination: "$SPOKE_CDE".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec![
                    "a.cde.internal".to_string(),
                    "b.cde.internal".to_string(),
                    "c.cde.internal".to_string(),
                ],
                http_host: vec![],
                log: true,
                suricata_options: vec![],
                metadata: base_metadata("SEC-1001"),
            },
            default_deny_rule(),
        ]);
        policy.capacity_budget = 2;

        let diags = validate_policy(
            &policy,
            &env,
            NaiveDate::from_ymd_opt(2026, 12, 12).unwrap(),
        );
        assert!(diags.iter().any(|d| d.code == "CAPACITY_BUDGET_EXCEEDED"));
    }

    #[test]
    fn detects_strict_order_blackhole_and_sid_overlap_across_policies() {
        let env = sample_env();
        let ingress = PolicyFile {
            api_version: "sec-hub.io/v1".to_string(),
            policy_set: "ingress-test".to_string(),
            description: "Ingress policy with unscoped drop".to_string(),
            direction: Direction::NorthSouthIngress,
            sid_namespace_base: 1_000_000,
            capacity_budget: 50,
            rules: vec![default_deny_rule()],
        };
        let egress = PolicyFile {
            api_version: "sec-hub.io/v1".to_string(),
            policy_set: "egress-test".to_string(),
            description: "Egress policy sharing SID base".to_string(),
            direction: Direction::NorthSouthEgress,
            sid_namespace_base: 1_000_000,
            capacity_budget: 50,
            rules: vec![default_deny_rule()],
        };

        let diags = validate_policy_bundle(
            &[ingress, egress],
            &env,
            NaiveDate::from_ymd_opt(2026, 12, 12).unwrap(),
        );
        assert!(diags.iter().any(|d| d.code == "STRICT_ORDER_BLACKHOLE"));
        assert!(diags.iter().any(|d| d.code == "SID_NAMESPACE_OVERLAP"));
    }

    #[test]
    fn alert_rule_does_not_shadow_subsequent_terminating_rule() {
        let env = sample_env();
        let policy = sample_policy(vec![
            FirewallRule {
                id: "EW-001".to_string(),
                action: RuleAction::Alert,
                protocol: Protocol::Tcp,
                source: "$SPOKE_APP".to_string(),
                source_port: "any".to_string(),
                destination: "$SPOKE_CDE".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec![],
                http_host: vec![],
                log: true,
                suricata_options: vec![],
                metadata: base_metadata("SEC-1001"),
            },
            FirewallRule {
                id: "EW-002".to_string(),
                action: RuleAction::Pass,
                protocol: Protocol::Tls,
                source: "$SPOKE_APP".to_string(),
                source_port: "any".to_string(),
                destination: "$SPOKE_CDE".to_string(),
                destination_port: "443".to_string(),
                tls_sni: vec!["payments.cde.internal".to_string()],
                http_host: vec![],
                log: true,
                suricata_options: vec![],
                metadata: base_metadata("SEC-1002"),
            },
            default_deny_rule(),
        ]);

        let diags = validate_policy(
            &policy,
            &env,
            NaiveDate::from_ymd_opt(2026, 12, 12).unwrap(),
        );
        assert!(!diags.iter().any(|d| d.code == "SHADOWED_RULE"));
    }
}
