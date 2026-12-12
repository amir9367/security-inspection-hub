use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// AWS Network Firewall Stateful Rule Group export compatible with Terraform / AWS CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AnfwRuleGroupExport {
    pub rule_group_name: String,
    pub description: String,
    pub r#type: String,
    pub capacity: usize,
    pub rule_group: AnfwRuleGroupBody,
    pub metadata: AnfwArtifactMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AnfwRuleGroupBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_variables: Option<AnfwRuleVariables>,
    pub rules_source: AnfwRulesSource,
    pub stateful_rule_options: AnfwStatefulRuleOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AnfwRuleVariables {
    #[serde(rename = "IPSets")]
    pub ip_sets: BTreeMap<String, AnfwIpSet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AnfwIpSet {
    pub definition: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AnfwRulesSource {
    pub rules_string: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AnfwStatefulRuleOptions {
    pub rule_order: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnfwArtifactMetadata {
    pub generated_at_utc: String,
    pub sha256: String,
    pub rule_count: usize,
    pub environment: String,
}

/// Sanitizes text for inclusion inside a Suricata `msg:"..."` directive.
pub fn escape_suricata_msg(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "'")
        .replace(';', ",")
        .replace(['\n', '\r'], " ")
}
