use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EnvironmentConfig {
    pub environment: String,
    pub aliases: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    EastWest,
    NorthSouthEgress,
    NorthSouthIngress,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::EastWest => "east-west",
            Direction::NorthSouthEgress => "north-south-egress",
            Direction::NorthSouthIngress => "north-south-ingress",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Pass,
    Drop,
    Reject,
    Alert,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Pass => "pass",
            RuleAction::Drop => "drop",
            RuleAction::Reject => "reject",
            RuleAction::Alert => "alert",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Ip,
    Tls,
    Http,
    Dns,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => "icmp",
            Protocol::Ip => "ip",
            Protocol::Tls => "tls",
            Protocol::Http => "http",
            Protocol::Dns => "dns",
        }
    }

    /// Returns true if `self` is equal to or broader than `other`.
    pub fn covers(&self, other: Protocol) -> bool {
        if *self == Protocol::Ip || *self == other {
            return true;
        }
        matches!(
            (*self, other),
            (Protocol::Tcp, Protocol::Tls | Protocol::Http) | (Protocol::Udp, Protocol::Dns)
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicyFile {
    pub api_version: String,
    pub policy_set: String,
    #[serde(default)]
    pub description: String,
    pub direction: Direction,
    pub sid_namespace_base: u64,
    pub capacity_budget: usize,
    pub rules: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FirewallRule {
    pub id: String,
    pub action: RuleAction,
    pub protocol: Protocol,
    pub source: String,
    pub source_port: String,
    pub destination: String,
    pub destination_port: String,
    #[serde(default)]
    pub tls_sni: Vec<String>,
    #[serde(default)]
    pub http_host: Vec<String>,
    #[serde(default = "default_log")]
    pub log: bool,
    #[serde(default)]
    pub suricata_options: Vec<String>,
    pub metadata: RuleMetadata,
}

fn default_log() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleMetadata {
    pub change_ticket: String,
    pub owner: String,
    pub justification: String,
    pub compliance_controls: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticLevel {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub level: DiagnosticLevel,
    pub policy_set: String,
    pub rule_id: Option<String>,
    pub code: String,
    pub message: String,
}

impl Diagnostic {
    pub fn error(
        policy_set: impl Into<String>,
        rule_id: Option<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            level: DiagnosticLevel::Error,
            policy_set: policy_set.into(),
            rule_id,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn warning(
        policy_set: impl Into<String>,
        rule_id: Option<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            level: DiagnosticLevel::Warning,
            policy_set: policy_set.into(),
            rule_id,
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Normalized policy representation exported for OPA/Conftest evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedPolicyBundle {
    pub environment: String,
    pub generated_at_utc: String,
    pub policy_sets: Vec<NormalizedPolicySet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedPolicySet {
    pub policy_set: String,
    pub direction: Direction,
    pub capacity_budget: usize,
    pub emitted_rule_count: usize,
    pub rules: Vec<NormalizedRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedRule {
    pub id: String,
    pub action: RuleAction,
    pub protocol: Protocol,
    pub source_raw: String,
    pub source_resolved: String,
    pub source_port: String,
    pub destination_raw: String,
    pub destination_resolved: String,
    pub destination_port: String,
    pub tls_sni: Vec<String>,
    pub http_host: Vec<String>,
    pub log: bool,
    pub metadata: RuleMetadata,
}
