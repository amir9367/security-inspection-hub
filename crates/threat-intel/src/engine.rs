use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use hub_common::suricata::AnfwRuleGroupBody;
use hub_common::{
    collapse_cidrs, domain_matches_suffix, escape_suricata_msg, sha256_hex, AnfwArtifactMetadata,
    AnfwRuleGroupExport, AnfwRulesSource, AnfwStatefulRuleOptions, Ipv4Cidr,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{CircuitBreakerConfig, FeedRegistry, SafelistConfig};
use crate::parser::{parse_feed_content, RawIndicator};

#[derive(Debug, Error)]
pub enum ThreatIntelError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML parse error at {path}: {source}")]
    Yaml {
        path: String,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("feed fetch error for '{feed}': {reason}")]
    FeedFetch { feed: String, reason: String },
    #[error("feed parse error: {0}")]
    FeedParse(String),
    #[error("invalid safelist CIDR '{cidr}': {reason}")]
    InvalidSafelist { cidr: String, reason: String },
    #[error("circuit breaker TRIPPED: {reason}")]
    CircuitBreakerTripped { reason: String },
}

pub trait FeedFetcher {
    fn fetch(&self, feed_name: &str, source: &str) -> Result<String, ThreatIntelError>;
}

/// Default fetcher: reads local paths directly; fetches HTTP(S) feeds via `curl` when configured.
pub struct HybridFeedFetcher;

impl FeedFetcher for HybridFeedFetcher {
    fn fetch(&self, feed_name: &str, source: &str) -> Result<String, ThreatIntelError> {
        if source.starts_with("http://") || source.starts_with("https://") {
            let output = Command::new("curl")
                .args([
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "15",
                    source,
                ])
                .output()
                .map_err(|e| ThreatIntelError::FeedFetch {
                    feed: feed_name.to_string(),
                    reason: format!("failed to execute curl: {e}"),
                })?;
            if !output.status.success() {
                return Err(ThreatIntelError::FeedFetch {
                    feed: feed_name.to_string(),
                    reason: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                });
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            fs::read_to_string(source).map_err(|source_err| ThreatIntelError::Io {
                path: source.to_string(),
                source: source_err,
            })
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafelistSuppression {
    pub feed: String,
    pub indicator: String,
    pub matched_safelist: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedAuditStats {
    pub feed_name: String,
    pub raw_ip_count: usize,
    pub raw_domain_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub environment: String,
    pub generated_at_utc: String,
    pub bundle_sha256: String,
    pub total_indicators: usize,
    pub collapsed_cidr_count: usize,
    pub domain_count: usize,
    pub emitted_suricata_rules: usize,
    pub suppressed_by_safelist: Vec<SafelistSuppression>,
    pub feed_stats: Vec<FeedAuditStats>,
}

#[derive(Debug, Clone)]
pub struct SyncOutput {
    pub manifest: SnapshotManifest,
    pub suricata_rules: String,
    pub anfw_export: AnfwRuleGroupExport,
    pub collapsed_cidrs: Vec<Ipv4Cidr>,
    pub blocked_domains: Vec<String>,
}

pub fn load_feed_registry(path: &Path) -> Result<FeedRegistry, ThreatIntelError> {
    let raw = fs::read_to_string(path).map_err(|source| ThreatIntelError::Io {
        path: path.display().to_string(),
        source,
    })?;
    serde_yaml::from_str(&raw).map_err(|source| ThreatIntelError::Yaml {
        path: path.display().to_string(),
        source,
    })
}

pub fn load_safelist(path: &Path) -> Result<SafelistConfig, ThreatIntelError> {
    let raw = fs::read_to_string(path).map_err(|source| ThreatIntelError::Io {
        path: path.display().to_string(),
        source,
    })?;
    serde_yaml::from_str(&raw).map_err(|source| ThreatIntelError::Yaml {
        path: path.display().to_string(),
        source,
    })
}

pub fn load_manifest(path: &Path) -> Result<SnapshotManifest, ThreatIntelError> {
    let raw = fs::read_to_string(path).map_err(|source| ThreatIntelError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn evaluate_circuit_breaker(
    cfg: &CircuitBreakerConfig,
    current_total: usize,
    previous: Option<&SnapshotManifest>,
) -> Result<(), ThreatIntelError> {
    if current_total < cfg.min_total_indicators {
        return Err(ThreatIntelError::CircuitBreakerTripped {
            reason: format!(
                "indicator count ({current_total}) fell below min_total_indicators ({})",
                cfg.min_total_indicators
            ),
        });
    }

    if let Some(prev) = previous {
        if prev.total_indicators > 0 {
            let prev_f = prev.total_indicators as f64;
            let curr_f = current_total as f64;
            if curr_f > prev_f {
                let surge_pct = ((curr_f - prev_f) / prev_f) * 100.0;
                if surge_pct > cfg.max_surge_percent {
                    return Err(ThreatIntelError::CircuitBreakerTripped {
                        reason: format!(
                            "anomalous indicator surge of {surge_pct:.1}% ({} -> {}), exceeding max_surge_percent ({:.1}%)",
                            prev.total_indicators, current_total, cfg.max_surge_percent
                        ),
                    });
                }
            } else if curr_f < prev_f {
                let drop_pct = ((prev_f - curr_f) / prev_f) * 100.0;
                if drop_pct > cfg.max_drop_percent {
                    return Err(ThreatIntelError::CircuitBreakerTripped {
                        reason: format!(
                            "anomalous indicator drop of {drop_pct:.1}% ({} -> {}), exceeding max_drop_percent ({:.1}%)",
                            prev.total_indicators, current_total, cfg.max_drop_percent
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}

pub fn run_threat_intel_sync(
    registry: &FeedRegistry,
    safelist: &SafelistConfig,
    fetcher: &dyn FeedFetcher,
    environment: &str,
    previous_manifest: Option<&SnapshotManifest>,
    force_bypass_breaker: bool,
) -> Result<SyncOutput, ThreatIntelError> {
    // Parse protected safelist CIDRs upfront.
    let mut protected_cidrs: Vec<(Ipv4Cidr, String)> = Vec::new();
    for entry in &safelist.protected_cidrs {
        let parsed =
            Ipv4Cidr::parse(&entry.cidr).map_err(|e| ThreatIntelError::InvalidSafelist {
                cidr: entry.cidr.clone(),
                reason: e.to_string(),
            })?;
        protected_cidrs.push((parsed, entry.reason.clone()));
    }

    // Track highest confidence + provenance per indicator.
    let mut ip_candidates: BTreeMap<Ipv4Cidr, (u8, BTreeSet<String>)> = BTreeMap::new();
    let mut domain_candidates: BTreeMap<String, (u8, BTreeSet<String>)> = BTreeMap::new();
    let mut suppressions: Vec<SafelistSuppression> = Vec::new();
    let mut feed_stats: Vec<FeedAuditStats> = Vec::new();

    for feed in &registry.feeds {
        if !feed.enabled {
            continue;
        }
        let payload = fetcher.fetch(&feed.name, &feed.source)?;
        let parsed = parse_feed_content(&feed.name, feed.kind, feed.confidence, &payload)
            .map_err(ThreatIntelError::FeedParse)?;

        let mut raw_ip_count = 0usize;
        let mut raw_domain_count = 0usize;

        for item in parsed {
            match item.indicator {
                RawIndicator::Ipv4(cidr) => {
                    raw_ip_count += 1;
                    // Anti-lockout check
                    if let Some((prot, reason)) =
                        protected_cidrs.iter().find(|(prot, _)| cidr.overlaps(prot))
                    {
                        suppressions.push(SafelistSuppression {
                            feed: item.feed_name,
                            indicator: cidr.to_string(),
                            matched_safelist: prot.to_string(),
                            reason: reason.clone(),
                        });
                        continue;
                    }
                    let entry = ip_candidates
                        .entry(cidr)
                        .or_insert_with(|| (item.confidence, BTreeSet::new()));
                    if item.confidence > entry.0 {
                        entry.0 = item.confidence;
                    }
                    entry.1.insert(item.feed_name);
                }
                RawIndicator::Domain(domain) => {
                    raw_domain_count += 1;
                    if let Some(prot) = safelist
                        .protected_domains
                        .iter()
                        .find(|p| domain_matches_suffix(&domain, &p.domain))
                    {
                        suppressions.push(SafelistSuppression {
                            feed: item.feed_name,
                            indicator: domain,
                            matched_safelist: prot.domain.clone(),
                            reason: prot.reason.clone(),
                        });
                        continue;
                    }
                    let entry = domain_candidates
                        .entry(domain)
                        .or_insert_with(|| (item.confidence, BTreeSet::new()));
                    if item.confidence > entry.0 {
                        entry.0 = item.confidence;
                    }
                    entry.1.insert(item.feed_name);
                }
            }
        }

        feed_stats.push(FeedAuditStats {
            feed_name: feed.name.clone(),
            raw_ip_count,
            raw_domain_count,
        });
    }

    // Collapse CIDRs to minimize firewall capacity usage.
    let raw_cidrs: Vec<Ipv4Cidr> = ip_candidates.keys().copied().collect();
    let mut collapsed_cidrs = collapse_cidrs(&raw_cidrs);

    // Secondary anti-lockout verification after collapsing (defense in depth).
    collapsed_cidrs.retain(|c| !protected_cidrs.iter().any(|(prot, _)| c.overlaps(prot)));

    // Sort domains by highest confidence desc, then alphabetically, and enforce capacity cap.
    let mut ranked_domains: Vec<(String, u8, Vec<String>)> = domain_candidates
        .into_iter()
        .map(|(d, (conf, feeds))| (d, conf, feeds.into_iter().collect()))
        .collect();
    ranked_domains.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // Each domain emits 2 Suricata rules (TLS SNI + DNS query); each IP emits 2 rules (egress + ingress).
    let max_cidrs = (registry.max_ip_rules / 2).max(1);
    if collapsed_cidrs.len() > max_cidrs {
        collapsed_cidrs.truncate(max_cidrs);
    }

    let max_domains = (registry.max_domain_rules / 2).max(1);
    if ranked_domains.len() > max_domains {
        ranked_domains.truncate(max_domains);
    }

    let total_indicators = collapsed_cidrs.len() + ranked_domains.len();
    if !force_bypass_breaker {
        evaluate_circuit_breaker(
            &registry.circuit_breaker,
            total_indicators,
            previous_manifest,
        )?;
    }

    // Emit Suricata strict-order blocklist rules.
    let generated_at = Utc::now().to_rfc3339();
    let mut lines = vec![
        format!("# Automated Threat-Intelligence Blocklist ({environment})"),
        format!("# Generated UTC: {generated_at}"),
        format!(
            "# Collapsed CIDRs: {} | Domains: {} | Safelist Suppressions: {}",
            collapsed_cidrs.len(),
            ranked_domains.len(),
            suppressions.len()
        ),
        "# Evaluation Order: STRICT_ORDER".to_string(),
    ];

    let mut next_sid = registry.sid_namespace_base + 1;
    let mut emitted_rules = 0usize;

    for cidr in &collapsed_cidrs {
        let cidr_str = cidr.to_string();
        let msg_out = escape_suricata_msg(&format!("TI-BLOCK outbound traffic to {cidr_str}"));
        let msg_in = escape_suricata_msg(&format!("TI-BLOCK inbound traffic from {cidr_str}"));

        lines.push(format!(
            "drop ip any any -> {cidr_str} any (msg:\"{msg_out}\"; classtype:trojan-activity; metadata:source threat-intel, direction egress; sid:{next_sid}; rev:1;)"
        ));
        next_sid += 1;
        emitted_rules += 1;

        lines.push(format!(
            "drop ip {cidr_str} any -> any any (msg:\"{msg_in}\"; classtype:trojan-activity; metadata:source threat-intel, direction ingress; sid:{next_sid}; rev:1;)"
        ));
        next_sid += 1;
        emitted_rules += 1;
    }

    let mut blocked_domains = Vec::with_capacity(ranked_domains.len());
    for (domain, confidence, feeds) in &ranked_domains {
        blocked_domains.push(domain.clone());
        let sources = feeds.join(",");
        let msg_tls = escape_suricata_msg(&format!(
            "TI-BLOCK malicious TLS SNI {domain} (conf={confidence}, feeds={sources})"
        ));
        let msg_dns = escape_suricata_msg(&format!(
            "TI-BLOCK malicious DNS query {domain} (conf={confidence}, feeds={sources})"
        ));

        lines.push(format!(
            "drop tls any any -> any any (msg:\"{msg_tls}\"; flow:to_server,established; tls.sni; content:\"{domain}\"; dotprefix; endswith; nocase; classtype:trojan-activity; sid:{next_sid}; rev:1;)"
        ));
        next_sid += 1;
        emitted_rules += 1;

        lines.push(format!(
            "drop dns any any -> any 53 (msg:\"{msg_dns}\"; dns.query; content:\"{domain}\"; endswith; nocase; classtype:trojan-activity; sid:{next_sid}; rev:1;)"
        ));
        next_sid += 1;
        emitted_rules += 1;
    }

    let suricata_rules = format!("{}\n", lines.join("\n"));
    let bundle_sha256 = sha256_hex(suricata_rules.as_bytes());

    let anfw_export = AnfwRuleGroupExport {
        rule_group_name: format!("sec-hub-{environment}-threat-intel-blocklist"),
        description:
            "Automated Threat-Intelligence IP & Domain Blocklist (Managed by Rust TI Sync)"
                .to_string(),
        r#type: "STATEFUL".to_string(),
        capacity: registry.max_ip_rules + registry.max_domain_rules,
        rule_group: AnfwRuleGroupBody {
            rule_variables: None,
            rules_source: AnfwRulesSource {
                rules_string: suricata_rules.clone(),
            },
            stateful_rule_options: AnfwStatefulRuleOptions {
                rule_order: "STRICT_ORDER".to_string(),
            },
        },
        metadata: AnfwArtifactMetadata {
            generated_at_utc: generated_at.clone(),
            sha256: bundle_sha256.clone(),
            rule_count: emitted_rules,
            environment: environment.to_string(),
        },
    };

    let manifest = SnapshotManifest {
        environment: environment.to_string(),
        generated_at_utc: generated_at,
        bundle_sha256,
        total_indicators,
        collapsed_cidr_count: collapsed_cidrs.len(),
        domain_count: blocked_domains.len(),
        emitted_suricata_rules: emitted_rules,
        suppressed_by_safelist: suppressions,
        feed_stats,
    };

    Ok(SyncOutput {
        manifest,
        suricata_rules,
        anfw_export,
        collapsed_cidrs,
        blocked_domains,
    })
}

pub fn write_sync_outputs(output: &SyncOutput, out_dir: &Path) -> Result<(), ThreatIntelError> {
    fs::create_dir_all(out_dir).map_err(|source| ThreatIntelError::Io {
        path: out_dir.display().to_string(),
        source,
    })?;

    let rules_path = out_dir.join("threat-intel.rules");
    fs::write(&rules_path, &output.suricata_rules).map_err(|source| ThreatIntelError::Io {
        path: rules_path.display().to_string(),
        source,
    })?;

    let anfw_path = out_dir.join("threat-intel.anfw.json");
    fs::write(
        &anfw_path,
        serde_json::to_string_pretty(&output.anfw_export)?,
    )
    .map_err(|source| ThreatIntelError::Io {
        path: anfw_path.display().to_string(),
        source,
    })?;

    let manifest_path = out_dir.join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&output.manifest)?,
    )
    .map_err(|source| ThreatIntelError::Io {
        path: manifest_path.display().to_string(),
        source,
    })?;

    Ok(())
}
