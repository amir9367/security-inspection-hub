use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CidrError {
    #[error("invalid IPv4 address or CIDR '{0}'")]
    InvalidFormat(String),
    #[error("invalid CIDR prefix length '{0}' (must be 0..=32)")]
    InvalidPrefix(String),
}

/// Canonical IPv4 CIDR block with host bits zeroed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    network: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, CidrError> {
        if prefix_len > 32 {
            return Err(CidrError::InvalidPrefix(prefix_len.to_string()));
        }
        let mask = prefix_mask(prefix_len);
        let network = u32::from(ip) & mask;
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn parse(input: &str) -> Result<Self, CidrError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CidrError::InvalidFormat(input.to_string()));
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip = Ipv4Addr::from_str(ip_part)
                .map_err(|_| CidrError::InvalidFormat(trimmed.to_string()))?;
            let prefix_len = prefix_part
                .parse::<u8>()
                .map_err(|_| CidrError::InvalidPrefix(prefix_part.to_string()))?;
            Self::new(ip, prefix_len)
        } else {
            let ip = Ipv4Addr::from_str(trimmed)
                .map_err(|_| CidrError::InvalidFormat(trimmed.to_string()))?;
            Self::new(ip, 32)
        }
    }

    pub fn network(&self) -> u32 {
        self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn start_ip(&self) -> u32 {
        self.network
    }

    pub fn end_ip(&self) -> u32 {
        let mask = prefix_mask(self.prefix_len);
        self.network | !mask
    }

    pub fn contains_cidr(&self, other: &Self) -> bool {
        self.start_ip() <= other.start_ip() && self.end_ip() >= other.end_ip()
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.start_ip() <= other.end_ip() && other.start_ip() <= self.end_ip()
    }

    /// Returns the merged parent CIDR if `self` and `other` are exact aligned siblings.
    pub fn merge_sibling(&self, other: &Self) -> Option<Self> {
        if self.prefix_len == 0 || self.prefix_len != other.prefix_len {
            return None;
        }
        let parent_prefix = self.prefix_len - 1;
        let parent_mask = prefix_mask(parent_prefix);
        let p1 = self.network & parent_mask;
        let p2 = other.network & parent_mask;
        if p1 == p2 && self.network != other.network {
            Some(Self {
                network: p1,
                prefix_len: parent_prefix,
            })
        } else {
            None
        }
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix_len)
    }
}

#[inline]
fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

/// Deduplicates, removes subsumed CIDRs, and merges adjacent aligned sibling CIDRs
/// to minimize firewall rule capacity consumption.
pub fn collapse_cidrs(cidrs: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    if cidrs.is_empty() {
        return Vec::new();
    }

    let mut sorted = cidrs.to_vec();
    // Sort by network ascending, then wider prefix (smaller prefix_len) first.
    sorted.sort_by_key(|c| (c.network, c.prefix_len));
    sorted.dedup();

    // Remove subsumed CIDRs.
    let mut reduced: Vec<Ipv4Cidr> = Vec::with_capacity(sorted.len());
    for cidr in sorted {
        if let Some(last) = reduced.last() {
            if last.contains_cidr(&cidr) {
                continue;
            }
        }
        reduced.push(cidr);
    }

    // Iteratively merge adjacent aligned siblings until convergence.
    let mut stack: Vec<Ipv4Cidr> = Vec::with_capacity(reduced.len());
    for cidr in reduced {
        stack.push(cidr);
        while stack.len() >= 2 {
            let right = stack[stack.len() - 1];
            let left = stack[stack.len() - 2];
            if let Some(merged) = left.merge_sibling(&right) {
                stack.pop();
                stack.pop();
                stack.push(merged);
            } else {
                break;
            }
        }
    }

    stack
}

/// Validates and normalizes a domain name (lowercase, no trailing dot).
pub fn normalize_domain(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 253 || !cleaned.contains('.') {
        return None;
    }
    let labels: Vec<&str> = cleaned.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some(cleaned)
}

/// Returns true if `domain` equals `protected_suffix` or is a subdomain of it.
pub fn domain_matches_suffix(domain: &str, protected_suffix: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let s = protected_suffix
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d == s {
        return true;
    }
    d.ends_with(&format!(".{s}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_cidr() {
        let host = Ipv4Cidr::parse("192.0.2.5").unwrap();
        assert_eq!(host.to_string(), "192.0.2.5/32");

        let net = Ipv4Cidr::parse("192.0.2.130/25").unwrap();
        assert_eq!(net.to_string(), "192.0.2.128/25");
    }

    #[test]
    fn collapses_subsumed_and_sibling_cidrs() {
        let input = vec![
            Ipv4Cidr::parse("192.0.2.0/25").unwrap(),
            Ipv4Cidr::parse("192.0.2.128/25").unwrap(),
            Ipv4Cidr::parse("198.18.10.0/24").unwrap(),
            Ipv4Cidr::parse("198.18.11.0/24").unwrap(),
            Ipv4Cidr::parse("185.220.101.0/24").unwrap(),
            Ipv4Cidr::parse("185.220.101.42/32").unwrap(),
        ];

        let collapsed = collapse_cidrs(&input);
        let rendered: Vec<String> = collapsed.iter().map(|c| c.to_string()).collect();
        assert_eq!(
            rendered,
            vec!["185.220.101.0/24", "192.0.2.0/24", "198.18.10.0/23"]
        );
    }

    #[test]
    fn checks_overlap_and_containment() {
        let rfc1918 = Ipv4Cidr::parse("10.0.0.0/8").unwrap();
        let spoke = Ipv4Cidr::parse("10.10.0.0/16").unwrap();
        let public = Ipv4Cidr::parse("45.155.205.0/24").unwrap();

        assert!(rfc1918.contains_cidr(&spoke));
        assert!(rfc1918.overlaps(&spoke));
        assert!(!rfc1918.overlaps(&public));
    }

    #[test]
    fn normalizes_and_matches_domains() {
        assert_eq!(
            normalize_domain("API.Stripe.COM."),
            Some("api.stripe.com".to_string())
        );
        assert_eq!(normalize_domain("not_a_domain"), None);
        assert!(domain_matches_suffix(
            "sts.us-east-1.amazonaws.com",
            "amazonaws.com"
        ));
        assert!(domain_matches_suffix("amazonaws.com", "amazonaws.com"));
        assert!(!domain_matches_suffix("evilamazonaws.com", "amazonaws.com"));
    }
}
