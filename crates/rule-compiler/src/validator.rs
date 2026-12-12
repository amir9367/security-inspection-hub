use std::collections::HashSet;

use chrono::NaiveDate;
use hub_common::{normalize_domain, Ipv4Cidr};
use regex::Regex;

use crate::model::{
    Diagnostic, Direction, EnvironmentConfig, FirewallRule, PolicyFile, Protocol, RuleAction,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointMatch {
    Any,
    Cidr(Ipv4Cidr),
}

impl EndpointMatch {
    fn covers(&self, other: &EndpointMatch) -> bool {
        match (self, other) {
            (EndpointMatch::Any, _) => true,
            (EndpointMatch::Cidr(_), EndpointMatch::Any) => false,
            (EndpointMatch::Cidr(a), EndpointMatch::Cidr(b)) => a.contains_cidr(b),
        }
    }
}

pub fn resolve_endpoint(raw: &str, env: &EnvironmentConfig) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("any") {
        return Ok("any".to_string());
    }
    if let Some(alias_name) = trimmed.strip_prefix('$') {
        let value = env.aliases.get(alias_name).ok_or_else(|| {
            format!(
                "unknown network alias '{trimmed}' for env '{}'",
                env.environment
            )
        })?;
        let parsed = Ipv4Cidr::parse(value)
            .map_err(|e| format!("alias '{trimmed}' resolves to invalid CIDR '{value}': {e}"))?;
        return Ok(parsed.to_string());
    }
    let parsed = Ipv4Cidr::parse(trimmed)
        .map_err(|e| format!("invalid CIDR/IP endpoint '{trimmed}': {e}"))?;
    Ok(parsed.to_string())
}

fn parse_endpoint_match(resolved: &str) -> Result<EndpointMatch, String> {
    if resolved == "any" {
        Ok(EndpointMatch::Any)
    } else {
        Ipv4Cidr::parse(resolved)
            .map(EndpointMatch::Cidr)
            .map_err(|e| e.to_string())
    }
}

pub fn validate_port_spec(spec: &str) -> Result<(), String> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("any") {
        return Ok(());
    }
    let body = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    for part in body.split(',') {
        let item = part.trim().trim_start_matches('!');
        if item.is_empty() {
            return Err(format!("empty port entry in '{spec}'"));
        }
        if let Some((start_s, end_s)) = item.split_once(':') {
            let start = start_s
                .parse::<u16>()
                .map_err(|_| format!("invalid start port '{start_s}' in '{spec}'"))?;
            let end = end_s
                .parse::<u16>()
                .map_err(|_| format!("invalid end port '{end_s}' in '{spec}'"))?;
            if start == 0 || end == 0 || start > end {
                return Err(format!("invalid port range '{item}' in '{spec}'"));
            }
        } else {
            let port = item
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{item}' in '{spec}'"))?;
            if port == 0 {
                return Err(format!("port 0 is not allowed in '{spec}'"));
            }
        }
    }
    Ok(())
}

pub fn estimated_rule_capacity(rule: &FirewallRule) -> usize {
    let sni_factor = rule.tls_sni.len().max(1);
    let host_factor = rule.http_host.len().max(1);
    sni_factor * host_factor
}

/// Validates a policy file against schema constraints, regulated security guardrails,
/// expiry dates, capacity budgets, and rule shadowing.
pub fn validate_policy(
    policy: &PolicyFile,
    env: &EnvironmentConfig,
    reference_date: NaiveDate,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let pset = &policy.policy_set;

    if policy.api_version != "sec-hub.io/v1" {
        diagnostics.push(Diagnostic::error(
            pset,
            None,
            "INVALID_API_VERSION",
            format!(
                "expected api_version 'sec-hub.io/v1', got '{}'",
                policy.api_version
            ),
        ));
    }

    if policy.rules.is_empty() {
        diagnostics.push(Diagnostic::error(
            pset,
            None,
            "EMPTY_POLICY_SET",
            "policy set must contain at least one rule (including terminal default-deny)",
        ));
        return diagnostics;
    }

    if policy.sid_namespace_base < 1_000_000 || policy.sid_namespace_base >= 9_000_000 {
        diagnostics.push(Diagnostic::error(
            pset,
            None,
            "INVALID_SID_BASE",
            format!(
                "sid_namespace_base {} must be within 1000000..=8999999 (9000000+ reserved for threat-intel)",
                policy.sid_namespace_base
            ),
        ));
    }

    let id_re = Regex::new(r"^[A-Z]{2,4}-[0-9]{3,5}$").expect("valid rule id regex");
    let ticket_re = Regex::new(r"^(SEC|CHG|CAB)-[0-9]{3,6}$").expect("valid ticket regex");

    let mut seen_ids = HashSet::new();
    let mut total_capacity = 0usize;

    // Track prior terminating rules for shadow detection:
    // (id, protocol, src, src_port, dst, dst_port, has_l7_filter)
    let mut prior_rules: Vec<(
        String,
        Protocol,
        EndpointMatch,
        String,
        EndpointMatch,
        String,
        bool,
    )> = Vec::new();

    for (idx, rule) in policy.rules.iter().enumerate() {
        let is_last = idx + 1 == policy.rules.len();

        if !id_re.is_match(&rule.id) {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "INVALID_RULE_ID",
                format!(
                    "rule id '{}' must match ^[A-Z]{{2,4}}-[0-9]{{3,5}}$",
                    rule.id
                ),
            ));
        }

        if !seen_ids.insert(rule.id.clone()) {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "DUPLICATE_RULE_ID",
                format!("duplicate rule id '{}'", rule.id),
            ));
        }

        // Metadata governance checks
        if !ticket_re.is_match(&rule.metadata.change_ticket) {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "INVALID_CHANGE_TICKET",
                format!(
                    "change_ticket '{}' must match SEC-###, CHG-###, or CAB-###",
                    rule.metadata.change_ticket
                ),
            ));
        }
        if rule.metadata.owner.trim().len() < 3 {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "MISSING_OWNER",
                "metadata.owner must be at least 3 characters",
            ));
        }
        if rule.metadata.justification.trim().len() < 10 {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "WEAK_JUSTIFICATION",
                "metadata.justification must explain business/security purpose (>= 10 chars)",
            ));
        }
        if rule.metadata.compliance_controls.is_empty() {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "MISSING_COMPLIANCE_MAPPING",
                "at least one compliance control tag (e.g., NIST-SC-7, PCI-DSS-1.2.1) is required",
            ));
        }

        // Expiry check
        if let Some(exp_raw) = &rule.metadata.expires_at {
            match NaiveDate::parse_from_str(exp_raw.trim(), "%Y-%m-%d") {
                Ok(exp_date) => {
                    if exp_date < reference_date {
                        diagnostics.push(Diagnostic::error(
                            pset,
                            Some(rule.id.clone()),
                            "EXPIRED_RULE",
                            format!(
                                "temporary exception expired on {} (reference date: {})",
                                exp_date, reference_date
                            ),
                        ));
                    }
                }
                Err(_) => {
                    diagnostics.push(Diagnostic::error(
                        pset,
                        Some(rule.id.clone()),
                        "INVALID_EXPIRY_DATE",
                        format!("expires_at '{}' must use YYYY-MM-DD format", exp_raw),
                    ));
                }
            }
        }

        // Port checks
        if let Err(e) = validate_port_spec(&rule.source_port) {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "INVALID_SOURCE_PORT",
                e,
            ));
        }
        if let Err(e) = validate_port_spec(&rule.destination_port) {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "INVALID_DEST_PORT",
                e,
            ));
        }

        // SNI / HTTP host checks
        for sni in &rule.tls_sni {
            if normalize_domain(sni).is_none() {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "INVALID_TLS_SNI",
                    format!("invalid TLS SNI domain '{}'", sni),
                ));
            }
        }
        for host in &rule.http_host {
            if normalize_domain(host).is_none() {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "INVALID_HTTP_HOST",
                    format!("invalid HTTP host domain '{}'", host),
                ));
            }
        }

        // Logging requirement for drops/rejects
        if matches!(rule.action, RuleAction::Drop | RuleAction::Reject) && !rule.log {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(rule.id.clone()),
                "UNLOGGED_DENY_RULE",
                "regulated baseline requires log: true on all drop/reject rules",
            ));
        }

        // Endpoint resolution & security guardrails
        let src_resolved = resolve_endpoint(&rule.source, env);
        let dst_resolved = resolve_endpoint(&rule.destination, env);

        let src_match = match &src_resolved {
            Ok(val) => parse_endpoint_match(val).ok(),
            Err(e) => {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "INVALID_SOURCE_ENDPOINT",
                    e.clone(),
                ));
                None
            }
        };

        let dst_match = match &dst_resolved {
            Ok(val) => parse_endpoint_match(val).ok(),
            Err(e) => {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "INVALID_DEST_ENDPOINT",
                    e.clone(),
                ));
                None
            }
        };

        let has_l7_filter = !rule.tls_sni.is_empty()
            || !rule.http_host.is_empty()
            || !rule.suricata_options.is_empty();

        // Guardrail: Block overly permissive allow rules
        if rule.action == RuleAction::Pass {
            let src_any = matches!(src_match, Some(EndpointMatch::Any));
            let dst_any = matches!(dst_match, Some(EndpointMatch::Any));
            let dst_port_any = rule.destination_port.trim().eq_ignore_ascii_case("any");

            if src_any && dst_any {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "FORBIDDEN_ANY_TO_ANY_ALLOW",
                    "pass rule from any -> any is forbidden in regulated environments",
                ));
            } else if dst_any && dst_port_any {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "FORBIDDEN_UNRESTRICTED_EGRESS_PORT",
                    "pass rule to destination 'any' must specify explicit destination_port(s)",
                ));
            } else if dst_any && !has_l7_filter {
                diagnostics.push(Diagnostic::error(
                    pset,
                    Some(rule.id.clone()),
                    "UNSCOPED_INTERNET_ALLOW",
                    "pass rule to destination 'any' must constrain L7 tls_sni, http_host, or suricata_options",
                ));
            }
        }

        // Shadowing check against prior terminating rules (excluding terminal default-deny itself).
        // Note: `alert` rules do not terminate evaluation in Suricata STRICT_ORDER.
        if !is_last {
            if let (Some(sm), Some(dm)) = (src_match, dst_match) {
                for (prev_id, prev_proto, prev_src, prev_sport, prev_dst, prev_dport, prev_l7) in
                    &prior_rules
                {
                    let sport_covers =
                        prev_sport.eq_ignore_ascii_case("any") || prev_sport == &rule.source_port;
                    let dport_covers = prev_dport.eq_ignore_ascii_case("any")
                        || prev_dport == &rule.destination_port;
                    if !prev_l7
                        && prev_proto.covers(rule.protocol)
                        && prev_src.covers(&sm)
                        && sport_covers
                        && prev_dst.covers(&dm)
                        && dport_covers
                    {
                        diagnostics.push(Diagnostic::warning(
                            pset,
                            Some(rule.id.clone()),
                            "SHADOWED_RULE",
                            format!(
                                "rule '{}' is shadowed by broader earlier rule '{}'",
                                rule.id, prev_id
                            ),
                        ));
                    }
                }
                if rule.action != RuleAction::Alert {
                    prior_rules.push((
                        rule.id.clone(),
                        rule.protocol,
                        sm,
                        rule.source_port.clone(),
                        dm,
                        rule.destination_port.clone(),
                        has_l7_filter,
                    ));
                }
            }
        }

        total_capacity += estimated_rule_capacity(rule);
    }

    // Mandatory terminal fail-closed default-deny rule
    if let Some(last) = policy.rules.last() {
        let is_ip_any_port_deny = matches!(last.action, RuleAction::Drop | RuleAction::Reject)
            && last.protocol == Protocol::Ip
            && last.source_port.trim().eq_ignore_ascii_case("any")
            && last.destination_port.trim().eq_ignore_ascii_case("any")
            && last.tls_sni.is_empty()
            && last.http_host.is_empty()
            && last.suricata_options.is_empty();

        let is_global_any_any = last.source.trim().eq_ignore_ascii_case("any")
            && last.destination.trim().eq_ignore_ascii_case("any");

        let is_valid_terminal = match policy.direction {
            Direction::NorthSouthEgress => is_ip_any_port_deny && is_global_any_any,
            Direction::EastWest | Direction::NorthSouthIngress => is_ip_any_port_deny,
        };

        if !is_valid_terminal {
            diagnostics.push(Diagnostic::error(
                pset,
                Some(last.id.clone()),
                "MISSING_TERMINAL_DEFAULT_DENY",
                "last rule in every policy set must be a fail-closed default-deny (action: drop/reject, protocol: ip, any ports, no L7 filters; north-south-egress requires any -> any)",
            ));
        }
    }

    // Capacity budget enforcement
    if total_capacity > policy.capacity_budget {
        diagnostics.push(Diagnostic::error(
            pset,
            None,
            "CAPACITY_BUDGET_EXCEEDED",
            format!(
                "compiled rule count ({}) exceeds policy capacity_budget ({})",
                total_capacity, policy.capacity_budget
            ),
        ));
    }

    diagnostics
}

/// Validates a full set of policies including cross-policy invariants:
/// unique policy_set names, non-overlapping SID ranges, and STRICT_ORDER blackhole protection.
pub fn validate_policy_bundle(
    policies: &[PolicyFile],
    env: &EnvironmentConfig,
    reference_date: NaiveDate,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut seen_sets = HashSet::new();
    let mut sid_ranges: Vec<(String, u64, u64)> = Vec::new();

    for policy in policies {
        diagnostics.extend(validate_policy(policy, env, reference_date));

        if !seen_sets.insert(policy.policy_set.clone()) {
            diagnostics.push(Diagnostic::error(
                &policy.policy_set,
                None,
                "DUPLICATE_POLICY_SET",
                format!("duplicate policy_set '{}'", policy.policy_set),
            ));
        }

        let emitted: usize = policy.rules.iter().map(estimated_rule_capacity).sum();
        if emitted > 0 {
            let start = policy.sid_namespace_base + 1;
            let end = policy.sid_namespace_base + emitted as u64;
            for (other_set, other_start, other_end) in &sid_ranges {
                if start <= *other_end && *other_start <= end {
                    diagnostics.push(Diagnostic::error(
                        &policy.policy_set,
                        None,
                        "SID_NAMESPACE_OVERLAP",
                        format!(
                            "SID range {start}..={end} overlaps with policy set '{other_set}' ({other_start}..={other_end})"
                        ),
                    ));
                }
            }
            sid_ranges.push((policy.policy_set.clone(), start, end));
        }

        // Prevent STRICT_ORDER blackholing in multi-group deployments:
        // Priority 20 (ingress) and Priority 30 (east-west) must scope their terminal deny
        // so Priority 40 (egress) rules remain reachable.
        if policies.len() > 1
            && matches!(
                policy.direction,
                Direction::NorthSouthIngress | Direction::EastWest
            )
        {
            if let Some(last) = policy.rules.last() {
                let is_unscoped_drop = matches!(last.action, RuleAction::Drop | RuleAction::Reject)
                    && last.protocol == Protocol::Ip
                    && last.source.trim().eq_ignore_ascii_case("any")
                    && last.source_port.trim().eq_ignore_ascii_case("any")
                    && last.destination.trim().eq_ignore_ascii_case("any")
                    && last.destination_port.trim().eq_ignore_ascii_case("any")
                    && last.tls_sni.is_empty()
                    && last.http_host.is_empty();
                if is_unscoped_drop {
                    diagnostics.push(Diagnostic::error(
                        &policy.policy_set,
                        Some(last.id.clone()),
                        "STRICT_ORDER_BLACKHOLE",
                        "non-final STRICT_ORDER policy group cannot end with unscoped any -> any drop (scope to directional CIDR so downstream rule groups remain reachable)",
                    ));
                }
            }
        }
    }

    diagnostics
}
