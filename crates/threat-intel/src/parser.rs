use hub_common::{normalize_domain, Ipv4Cidr};
use regex::Regex;
use serde::Deserialize;

use crate::config::FeedKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawIndicator {
    Ipv4(Ipv4Cidr),
    Domain(String),
}

#[derive(Debug, Clone)]
pub struct ParsedIndicator {
    pub feed_name: String,
    pub confidence: u8,
    pub indicator: RawIndicator,
}

#[derive(Debug, Deserialize)]
struct StixBundle {
    #[serde(default)]
    objects: Vec<StixObject>,
}

#[derive(Debug, Deserialize)]
struct StixObject {
    #[serde(rename = "type")]
    obj_type: String,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    confidence: Option<u8>,
}

/// Parses feed payloads across Spamhaus DROP, plain IP/domain lists, and STIX 2.1 bundles.
pub fn parse_feed_content(
    feed_name: &str,
    kind: FeedKind,
    default_confidence: u8,
    content: &str,
) -> Result<Vec<ParsedIndicator>, String> {
    let mut results = Vec::new();

    match kind {
        FeedKind::SpamhausDrop => {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
                    continue;
                }
                let cidr_part = trimmed.split(';').next().unwrap_or("").trim();
                if let Ok(cidr) = Ipv4Cidr::parse(cidr_part) {
                    results.push(ParsedIndicator {
                        feed_name: feed_name.to_string(),
                        confidence: default_confidence,
                        indicator: RawIndicator::Ipv4(cidr),
                    });
                }
            }
        }
        FeedKind::PlainIpList => {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                let token = trimmed.split_whitespace().next().unwrap_or("");
                if let Ok(cidr) = Ipv4Cidr::parse(token) {
                    results.push(ParsedIndicator {
                        feed_name: feed_name.to_string(),
                        confidence: default_confidence,
                        indicator: RawIndicator::Ipv4(cidr),
                    });
                }
            }
        }
        FeedKind::PlainDomainList => {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                let token = trimmed.split_whitespace().next().unwrap_or("");
                if let Some(domain) = normalize_domain(token) {
                    results.push(ParsedIndicator {
                        feed_name: feed_name.to_string(),
                        confidence: default_confidence,
                        indicator: RawIndicator::Domain(domain),
                    });
                }
            }
        }
        FeedKind::Stix2Bundle => {
            let bundle: StixBundle = serde_json::from_str(content)
                .map_err(|e| format!("failed to parse STIX 2.1 bundle '{feed_name}': {e}"))?;
            let ip_re =
                Regex::new(r"ipv4-addr:value\s*=\s*'([^']+)'").expect("valid stix ip regex");
            let dom_re =
                Regex::new(r"domain-name:value\s*=\s*'([^']+)'").expect("valid stix domain regex");

            for obj in bundle.objects {
                if obj.obj_type != "indicator" {
                    continue;
                }
                let conf = obj.confidence.unwrap_or(default_confidence);
                let Some(pattern) = obj.pattern else {
                    continue;
                };
                for cap in ip_re.captures_iter(&pattern) {
                    if let Ok(cidr) = Ipv4Cidr::parse(&cap[1]) {
                        results.push(ParsedIndicator {
                            feed_name: feed_name.to_string(),
                            confidence: conf,
                            indicator: RawIndicator::Ipv4(cidr),
                        });
                    }
                }
                for cap in dom_re.captures_iter(&pattern) {
                    if let Some(domain) = normalize_domain(&cap[1]) {
                        results.push(ParsedIndicator {
                            feed_name: feed_name.to_string(),
                            confidence: conf,
                            indicator: RawIndicator::Domain(domain),
                        });
                    }
                }
            }
        }
    }

    Ok(results)
}
