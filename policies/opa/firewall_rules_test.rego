package seclub.firewall_rules_test

import data.seclub.firewall_rules
import rego.v1

test_valid_policy_passes if {
	res := firewall_rules.deny with input as {
		"policy_sets": [{
			"policy_set": "east-west",
			"direction": "east-west",
			"capacity_budget": 100,
			"emitted_rule_count": 2,
			"rules": [
				{
					"id": "EW-001",
					"action": "pass",
					"protocol": "tls",
					"source_resolved": "10.20.0.0/16",
					"source_port": "any",
					"destination_resolved": "10.10.0.0/16",
					"destination_port": "443",
					"tls_sni": ["payments.cde.internal"],
					"http_host": [],
					"log": true,
					"metadata": {
						"change_ticket": "SEC-1001",
						"owner": "payments-sec",
						"justification": "mTLS API traffic",
						"compliance_controls": ["NIST-SC-7"],
					},
				},
				{
					"id": "EW-999",
					"action": "drop",
					"protocol": "ip",
					"source_resolved": "10.0.0.0/8",
					"source_port": "any",
					"destination_resolved": "10.0.0.0/8",
					"destination_port": "any",
					"tls_sni": [],
					"http_host": [],
					"log": true,
					"metadata": {
						"change_ticket": "SEC-1000",
						"owner": "sec-arch",
						"justification": "Default deny for east-west spoke traffic",
						"compliance_controls": ["NIST-SC-7(5)"],
					},
				},
			],
		}],
	}
	count(res) == 0
}

test_any_to_any_allow_denied if {
	res := firewall_rules.deny with input as {
		"policy_sets": [{
			"policy_set": "bad-policy",
			"direction": "north-south-egress",
			"capacity_budget": 100,
			"emitted_rule_count": 2,
			"rules": [
				{
					"id": "EW-001",
					"action": "pass",
					"protocol": "tcp",
					"source_resolved": "any",
					"source_port": "any",
					"destination_resolved": "any",
					"destination_port": "443",
					"tls_sni": ["example.com"],
					"http_host": [],
					"log": true,
					"metadata": {
						"change_ticket": "SEC-1001",
						"owner": "ops",
						"justification": "Too broad",
						"compliance_controls": ["NIST-SC-7"],
					},
				},
				{
					"id": "EW-999",
					"action": "drop",
					"protocol": "ip",
					"source_resolved": "any",
					"source_port": "any",
					"destination_resolved": "any",
					"destination_port": "any",
					"tls_sni": [],
					"http_host": [],
					"log": true,
					"metadata": {
						"change_ticket": "SEC-1000",
						"owner": "sec-arch",
						"justification": "Default deny",
						"compliance_controls": ["NIST-SC-7(5)"],
					},
				},
			],
		}],
	}
	count(res) > 0
}

test_empty_policy_set_denied if {
	res := firewall_rules.deny with input as {
		"policy_sets": [{
			"policy_set": "empty-policy",
			"direction": "east-west",
			"capacity_budget": 100,
			"emitted_rule_count": 0,
			"rules": [],
		}],
	}
	count(res) > 0
}

test_strict_order_blackhole_denied if {
	res := firewall_rules.deny with input as {
		"policy_sets": [
			{
				"policy_set": "north-south-ingress-controls",
				"direction": "north-south-ingress",
				"capacity_budget": 100,
				"emitted_rule_count": 1,
				"rules": [{
					"id": "IN-999",
					"action": "drop",
					"protocol": "ip",
					"source_resolved": "any",
					"source_port": "any",
					"destination_resolved": "any",
					"destination_port": "any",
					"tls_sni": [],
					"http_host": [],
					"log": true,
					"metadata": {
						"change_ticket": "SEC-3000",
						"owner": "sec-arch",
						"justification": "Overly broad drop",
						"compliance_controls": ["NIST-SC-7(5)"],
					},
				}],
			},
			{
				"policy_set": "north-south-egress-controls",
				"direction": "north-south-egress",
				"capacity_budget": 100,
				"emitted_rule_count": 1,
				"rules": [{
					"id": "EG-999",
					"action": "drop",
					"protocol": "ip",
					"source_resolved": "any",
					"source_port": "any",
					"destination_resolved": "any",
					"destination_port": "any",
					"tls_sni": [],
					"http_host": [],
					"log": true,
					"metadata": {
						"change_ticket": "SEC-2000",
						"owner": "sec-arch",
						"justification": "Default deny",
						"compliance_controls": ["NIST-SC-7(5)"],
					},
				}],
			},
		],
	}
	count(res) > 0
}
