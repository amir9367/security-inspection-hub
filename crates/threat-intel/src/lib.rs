pub mod config;
pub mod engine;
pub mod parser;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::config::{
        CircuitBreakerConfig, FeedEntry, FeedKind, FeedRegistry, ProtectedCidr, ProtectedDomain,
        SafelistConfig,
    };
    use crate::engine::{
        evaluate_circuit_breaker, run_threat_intel_sync, FeedFetcher, SnapshotManifest,
        ThreatIntelError,
    };

    struct MemoryFetcher {
        data: HashMap<String, String>,
    }

    impl FeedFetcher for MemoryFetcher {
        fn fetch(&self, feed_name: &str, source: &str) -> Result<String, ThreatIntelError> {
            self.data
                .get(source)
                .cloned()
                .ok_or_else(|| ThreatIntelError::FeedFetch {
                    feed: feed_name.to_string(),
                    reason: format!("missing fixture {source}"),
                })
        }
    }

    fn test_safelist() -> SafelistConfig {
        SafelistConfig {
            api_version: "sec-hub.io/v1".to_string(),
            description: "test safelist".to_string(),
            protected_cidrs: vec![
                ProtectedCidr {
                    cidr: "10.0.0.0/8".to_string(),
                    reason: "RFC1918".to_string(),
                },
                ProtectedCidr {
                    cidr: "169.254.0.0/16".to_string(),
                    reason: "AWS IMDS".to_string(),
                },
            ],
            protected_domains: vec![ProtectedDomain {
                domain: "amazonaws.com".to_string(),
                reason: "AWS Control Plane".to_string(),
            }],
        }
    }

    fn test_registry() -> FeedRegistry {
        FeedRegistry {
            api_version: "sec-hub.io/v1".to_string(),
            sid_namespace_base: 9_000_000,
            max_ip_rules: 100,
            max_domain_rules: 100,
            circuit_breaker: CircuitBreakerConfig {
                min_total_indicators: 3,
                max_surge_percent: 50.0,
                max_drop_percent: 60.0,
            },
            feeds: vec![
                FeedEntry {
                    name: "spamhaus".to_string(),
                    kind: FeedKind::SpamhausDrop,
                    source: "mem://spamhaus".to_string(),
                    confidence: 95,
                    enabled: true,
                    description: "drop".to_string(),
                },
                FeedEntry {
                    name: "stix".to_string(),
                    kind: FeedKind::Stix2Bundle,
                    source: "mem://stix".to_string(),
                    confidence: 90,
                    enabled: true,
                    description: "stix".to_string(),
                },
            ],
        }
    }

    #[test]
    fn sync_collapses_cidrs_and_strips_safelisted_iocs() {
        let mut data = HashMap::new();
        data.insert(
            "mem://spamhaus".to_string(),
            "192.0.2.0/25 ; SBL1\n192.0.2.128/25 ; SBL2\n10.10.0.0/16 ; POISON\n169.254.169.254/32 ; IMDS\n45.155.205.0/24 ; SBL3\n".to_string(),
        );
        data.insert(
            "mem://stix".to_string(),
            r#"{
                "type": "bundle",
                "objects": [
                    {"type": "indicator", "pattern": "[domain-name:value = 'bad-c2.invalid']", "confidence": 99},
                    {"type": "indicator", "pattern": "[domain-name:value = 'sts.us-east-1.amazonaws.com']", "confidence": 90}
                ]
            }"#
            .to_string(),
        );

        let fetcher = MemoryFetcher { data };
        let out = run_threat_intel_sync(
            &test_registry(),
            &test_safelist(),
            &fetcher,
            "prod",
            None,
            false,
        )
        .unwrap();

        // 192.0.2.0/25 + 192.0.2.128/25 collapsed into 192.0.2.0/24; 10.10.0.0/16 and IMDS stripped!
        let cidrs: Vec<String> = out.collapsed_cidrs.iter().map(|c| c.to_string()).collect();
        assert_eq!(cidrs, vec!["45.155.205.0/24", "192.0.2.0/24"]);
        assert_eq!(out.blocked_domains, vec!["bad-c2.invalid"]);
        assert_eq!(out.manifest.suppressed_by_safelist.len(), 3);
        assert_eq!(out.manifest.emitted_suricata_rules, 6); // 2 IPs * 2 + 1 domain * 2
        assert!(out.suricata_rules.contains("sid:9000001;"));
        assert!(out
            .suricata_rules
            .contains("tls.sni; dotprefix; content:\".bad-c2.invalid\"; endswith; nocase;"));
        assert!(out
            .suricata_rules
            .contains("dns.query; dotprefix; content:\".bad-c2.invalid\"; endswith; nocase;"));
        assert!(!out.suricata_rules.contains("10.10.0.0/16"));
        assert!(!out.suricata_rules.contains("amazonaws.com"));
    }

    #[test]
    fn circuit_breaker_trips_on_surge_drop_and_empty() {
        let cfg = CircuitBreakerConfig {
            min_total_indicators: 5,
            max_surge_percent: 50.0,
            max_drop_percent: 60.0,
        };

        let prev = SnapshotManifest {
            environment: "prod".to_string(),
            generated_at_utc: "2026-12-12T00:00:00Z".to_string(),
            bundle_sha256: "abc".to_string(),
            total_indicators: 100,
            collapsed_cidr_count: 80,
            domain_count: 20,
            emitted_suricata_rules: 200,
            suppressed_by_safelist: vec![],
            feed_stats: vec![],
        };

        // Below minimum
        assert!(evaluate_circuit_breaker(&cfg, 2, Some(&prev)).is_err());
        // Surge +100% (> 50%)
        assert!(evaluate_circuit_breaker(&cfg, 200, Some(&prev)).is_err());
        // Drop -75% (> 60%)
        assert!(evaluate_circuit_breaker(&cfg, 25, Some(&prev)).is_err());
        // Normal +20% change passes
        assert!(evaluate_circuit_breaker(&cfg, 120, Some(&prev)).is_ok());
    }
}
