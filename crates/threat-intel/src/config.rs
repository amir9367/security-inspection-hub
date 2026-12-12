use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FeedRegistry {
    pub api_version: String,
    pub sid_namespace_base: u64,
    pub max_ip_rules: usize,
    pub max_domain_rules: usize,
    pub circuit_breaker: CircuitBreakerConfig,
    pub feeds: Vec<FeedEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CircuitBreakerConfig {
    pub min_total_indicators: usize,
    pub max_surge_percent: f64,
    pub max_drop_percent: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    SpamhausDrop,
    PlainIpList,
    PlainDomainList,
    Stix2Bundle,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FeedEntry {
    pub name: String,
    pub kind: FeedKind,
    pub source: String,
    pub confidence: u8,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SafelistConfig {
    pub api_version: String,
    #[serde(default)]
    pub description: String,
    pub protected_cidrs: Vec<ProtectedCidr>,
    pub protected_domains: Vec<ProtectedDomain>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProtectedCidr {
    pub cidr: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProtectedDomain {
    pub domain: String,
    pub reason: String,
}
