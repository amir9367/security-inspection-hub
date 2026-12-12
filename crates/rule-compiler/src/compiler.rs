use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{NaiveDate, Utc};
use hub_common::suricata::AnfwRuleGroupBody;
use hub_common::{
    escape_suricata_msg, normalize_domain, sha256_hex, AnfwArtifactMetadata, AnfwIpSet,
    AnfwRuleGroupExport, AnfwRuleVariables, AnfwRulesSource, AnfwStatefulRuleOptions,
};
use thiserror::Error;

use crate::model::{
    Diagnostic, DiagnosticLevel, Direction, EnvironmentConfig, FirewallRule,
    NormalizedPolicyBundle, NormalizedPolicySet, NormalizedRule, PolicyFile, Protocol,
};
use crate::validator::{resolve_endpoint, validate_policy_bundle};

#[derive(Debug, Error)]
pub enum CompilerError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML parse error in {path}: {source}")]
    Yaml {
        path: String,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("validation failed with {0} error(s)")]
    ValidationFailed(usize),
}

#[derive(Debug, Clone)]
pub struct CompiledPolicyOutput {
    pub policy_set: String,
    pub suricata_rules: String,
    pub anfw_export: AnfwRuleGroupExport,
    pub normalized: NormalizedPolicySet,
    pub emitted_rule_count: usize,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct CompileResult {
    pub environment: String,
    pub policies: Vec<CompiledPolicyOutput>,
    pub normalized_bundle: NormalizedPolicyBundle,
    pub diagnostics: Vec<Diagnostic>,
    pub markdown_summary: String,
}

pub fn load_environment(path: &Path) -> Result<EnvironmentConfig, CompilerError> {
    let raw = fs::read_to_string(path).map_err(|source| CompilerError::Io {
        path: path.display().to_string(),
        source,
    })?;
    serde_yaml::from_str(&raw).map_err(|source| CompilerError::Yaml {
        path: path.display().to_string(),
        source,
    })
}

pub fn discover_policy_files(rules_dir: &Path) -> Result<Vec<PathBuf>, CompilerError> {
    let subdirs = ["east-west", "north-south-egress", "north-south-ingress"];
    let mut files = Vec::new();
    for sub in subdirs {
        let dir = rules_dir.join(sub);
        if !dir.exists() {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|source| CompilerError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| CompilerError::Io {
                path: dir.display().to_string(),
                source,
            })?;
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
                .unwrap_or(false)
            {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

pub fn load_policy_file(path: &Path) -> Result<PolicyFile, CompilerError> {
    let raw = fs::read_to_string(path).map_err(|source| CompilerError::Io {
        path: path.display().to_string(),
        source,
    })?;
    serde_yaml::from_str(&raw).map_err(|source| CompilerError::Yaml {
        path: path.display().to_string(),
        source,
    })
}

fn emit_suricata_lines_for_rule(
    policy: &PolicyFile,
    rule: &FirewallRule,
    src: &str,
    dst: &str,
    next_sid: &mut u64,
) -> Vec<String> {
    let mut lines = Vec::new();
    let sni_list: Vec<Option<String>> = if rule.tls_sni.is_empty() {
        vec![None]
    } else {
        rule.tls_sni
            .iter()
            .filter_map(|d| normalize_domain(d))
            .map(Some)
            .collect()
    };

    let host_list: Vec<Option<String>> = if rule.http_host.is_empty() {
        vec![None]
    } else {
        rule.http_host
            .iter()
            .filter_map(|d| normalize_domain(d))
            .map(Some)
            .collect()
    };

    for sni in &sni_list {
        for host in &host_list {
            let sid = *next_sid;
            *next_sid += 1;

            let mut msg_parts = vec![
                format!("[{}]", rule.id),
                rule.metadata.change_ticket.clone(),
                rule.metadata.justification.clone(),
            ];
            if let Some(s) = sni {
                msg_parts.push(format!("sni={s}"));
            }
            if let Some(h) = host {
                msg_parts.push(format!("host={h}"));
            }
            let msg = escape_suricata_msg(&msg_parts.join(" "));

            let mut opts: Vec<String> = Vec::new();
            opts.push(format!("msg:\"{msg}\""));

            let has_custom_flow = rule
                .suricata_options
                .iter()
                .any(|opt| opt.trim().to_ascii_lowercase().starts_with("flow:"));
            if !has_custom_flow
                && matches!(
                    rule.protocol,
                    Protocol::Tcp | Protocol::Tls | Protocol::Http
                )
            {
                opts.push("flow:to_server,established".to_string());
            }

            if let Some(s) = sni {
                opts.push(format!(
                    "tls.sni; dotprefix; content:\".{s}\"; endswith; nocase"
                ));
            }
            if let Some(h) = host {
                opts.push(format!(
                    "http.host; dotprefix; content:\".{h}\"; endswith; nocase"
                ));
            }
            for custom in &rule.suricata_options {
                opts.push(custom.trim().trim_end_matches(';').to_string());
            }
            if !rule.log {
                opts.push("noalert".to_string());
            }

            opts.push(format!(
                "metadata:policy_set {}, direction {}, owner {}, ticket {}",
                policy.policy_set,
                policy.direction.as_str(),
                rule.metadata.owner,
                rule.metadata.change_ticket
            ));
            opts.push(format!("sid:{sid}"));
            opts.push("rev:1".to_string());

            let line = format!(
                "{} {} {} {} -> {} {} ({};)",
                rule.action.as_str(),
                rule.protocol.as_str(),
                src,
                rule.source_port,
                dst,
                rule.destination_port,
                opts.join("; ")
            );
            lines.push(line);
        }
    }

    lines
}

pub fn compile_policies(
    policies: &[PolicyFile],
    env: &EnvironmentConfig,
    reference_date: NaiveDate,
    strict_warnings: bool,
) -> Result<CompileResult, CompilerError> {
    let all_diagnostics = validate_policy_bundle(policies, env, reference_date);

    let error_count = all_diagnostics
        .iter()
        .filter(|d| d.level == DiagnosticLevel::Error)
        .count();
    let warning_count = all_diagnostics
        .iter()
        .filter(|d| d.level == DiagnosticLevel::Warning)
        .count();

    if error_count > 0 || (strict_warnings && warning_count > 0) {
        return Err(CompilerError::ValidationFailed(
            error_count + if strict_warnings { warning_count } else { 0 },
        ));
    }

    let generated_at = Utc::now().to_rfc3339();
    let mut compiled_outputs = Vec::new();
    let mut normalized_sets = Vec::new();

    let mut ip_sets = BTreeMap::new();
    for (k, v) in &env.aliases {
        ip_sets.insert(
            k.clone(),
            AnfwIpSet {
                definition: vec![v.clone()],
            },
        );
    }

    for policy in policies {
        let mut next_sid = policy.sid_namespace_base + 1;
        let mut suricata_lines = vec![
            format!("# Policy Set: {}", policy.policy_set),
            format!("# Direction: {}", policy.direction.as_str()),
            format!("# Environment: {}", env.environment),
            format!("# Description: {}", policy.description),
            "# Evaluation Order: STRICT_ORDER".to_string(),
        ];
        let mut normalized_rules = Vec::new();
        let mut emitted_count = 0usize;

        for rule in &policy.rules {
            let src_resolved = resolve_endpoint(&rule.source, env)
                .expect("validated source endpoint must resolve");
            let dst_resolved = resolve_endpoint(&rule.destination, env)
                .expect("validated destination endpoint must resolve");

            let lines = emit_suricata_lines_for_rule(
                policy,
                rule,
                &src_resolved,
                &dst_resolved,
                &mut next_sid,
            );
            emitted_count += lines.len();
            suricata_lines.extend(lines);

            normalized_rules.push(NormalizedRule {
                id: rule.id.clone(),
                action: rule.action,
                protocol: rule.protocol,
                source_raw: rule.source.clone(),
                source_resolved: src_resolved,
                source_port: rule.source_port.clone(),
                destination_raw: rule.destination.clone(),
                destination_resolved: dst_resolved,
                destination_port: rule.destination_port.clone(),
                tls_sni: rule.tls_sni.clone(),
                http_host: rule.http_host.clone(),
                log: rule.log,
                metadata: rule.metadata.clone(),
            });
        }

        let rules_string = format!("{}\n", suricata_lines.join("\n"));
        let sha256 = sha256_hex(rules_string.as_bytes());

        let anfw_export = AnfwRuleGroupExport {
            rule_group_name: format!("sec-hub-{}-{}", env.environment, policy.policy_set),
            description: policy.description.clone(),
            r#type: "STATEFUL".to_string(),
            capacity: policy.capacity_budget,
            rule_group: AnfwRuleGroupBody {
                rule_variables: Some(AnfwRuleVariables {
                    ip_sets: ip_sets.clone(),
                }),
                rules_source: AnfwRulesSource {
                    rules_string: rules_string.clone(),
                },
                stateful_rule_options: AnfwStatefulRuleOptions {
                    rule_order: "STRICT_ORDER".to_string(),
                },
            },
            metadata: AnfwArtifactMetadata {
                generated_at_utc: generated_at.clone(),
                sha256: sha256.clone(),
                rule_count: emitted_count,
                environment: env.environment.clone(),
            },
        };

        let normalized_set = NormalizedPolicySet {
            policy_set: policy.policy_set.clone(),
            direction: policy.direction,
            capacity_budget: policy.capacity_budget,
            emitted_rule_count: emitted_count,
            rules: normalized_rules,
        };

        normalized_sets.push(normalized_set.clone());
        compiled_outputs.push(CompiledPolicyOutput {
            policy_set: policy.policy_set.clone(),
            suricata_rules: rules_string,
            anfw_export,
            normalized: normalized_set,
            emitted_rule_count: emitted_count,
            sha256,
        });
    }

    let markdown_summary =
        render_markdown_summary(&env.environment, &compiled_outputs, &all_diagnostics);

    let normalized_bundle = NormalizedPolicyBundle {
        environment: env.environment.clone(),
        generated_at_utc: generated_at,
        policy_sets: normalized_sets,
    };

    Ok(CompileResult {
        environment: env.environment.clone(),
        policies: compiled_outputs,
        normalized_bundle,
        diagnostics: all_diagnostics,
        markdown_summary,
    })
}

fn render_markdown_summary(
    env: &str,
    policies: &[CompiledPolicyOutput],
    diagnostics: &[Diagnostic],
) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# GitOps Firewall Rule Compilation Summary (`{env}`)\n\n"
    ));
    md.push_str("| Policy Set | Direction | Emitted Suricata Rules | Capacity Budget | SHA-256 (prefix) |\n");
    md.push_str("| :--- | :--- | ---: | ---: | :--- |\n");
    for p in policies {
        md.push_str(&format!(
            "| `{}` | `{}` | {} | {} | `{}` |\n",
            p.policy_set,
            p.normalized.direction.as_str(),
            p.emitted_rule_count,
            p.normalized.capacity_budget,
            &p.sha256[..16]
        ));
    }
    md.push('\n');
    if diagnostics.is_empty() {
        md.push_str("All regulated policy guardrails passed with 0 errors and 0 warnings.\n");
    } else {
        md.push_str("## Diagnostics\n\n");
        for d in diagnostics {
            md.push_str(&format!(
                "- **{:?}** `[{}]` ({} / {}): {}\n",
                d.level,
                d.code,
                d.policy_set,
                d.rule_id.as_deref().unwrap_or("policy"),
                d.message
            ));
        }
    }
    md
}

pub fn write_compile_outputs(result: &CompileResult, out_dir: &Path) -> Result<(), CompilerError> {
    fs::create_dir_all(out_dir).map_err(|source| CompilerError::Io {
        path: out_dir.display().to_string(),
        source,
    })?;

    // Write per-policy artifacts and assemble combined-gitops.rules in STRICT_ORDER priority:
    // Priority 20: North-South Ingress -> Priority 30: East-West -> Priority 40: North-South Egress
    let mut ordered: Vec<&CompiledPolicyOutput> = result.policies.iter().collect();
    ordered.sort_by_key(|p| match p.normalized.direction {
        Direction::NorthSouthIngress => 1u8,
        Direction::EastWest => 2u8,
        Direction::NorthSouthEgress => 3u8,
    });

    let mut combined_suricata = String::new();
    for p in &ordered {
        let suricata_path = out_dir.join(format!("{}.rules", p.policy_set));
        fs::write(&suricata_path, &p.suricata_rules).map_err(|source| CompilerError::Io {
            path: suricata_path.display().to_string(),
            source,
        })?;

        let anfw_path = out_dir.join(format!("{}.anfw.json", p.policy_set));
        let anfw_json = serde_json::to_string_pretty(&p.anfw_export)?;
        fs::write(&anfw_path, anfw_json).map_err(|source| CompilerError::Io {
            path: anfw_path.display().to_string(),
            source,
        })?;

        combined_suricata.push_str(&p.suricata_rules);
        combined_suricata.push('\n');
    }

    let combined_path = out_dir.join("combined-gitops.rules");
    fs::write(&combined_path, &combined_suricata).map_err(|source| CompilerError::Io {
        path: combined_path.display().to_string(),
        source,
    })?;

    let normalized_path = out_dir.join("compiled-rules.json");
    let normalized_json = serde_json::to_string_pretty(&result.normalized_bundle)?;
    fs::write(&normalized_path, normalized_json).map_err(|source| CompilerError::Io {
        path: normalized_path.display().to_string(),
        source,
    })?;

    let summary_path = out_dir.join("rule-summary.md");
    fs::write(&summary_path, &result.markdown_summary).map_err(|source| CompilerError::Io {
        path: summary_path.display().to_string(),
        source,
    })?;

    Ok(())
}
