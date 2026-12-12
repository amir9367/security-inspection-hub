package seclub.firewall_rules

import rego.v1

# Deny empty policy sets (fail-open risk)
deny contains msg if {
	some pset in input.policy_sets
	count(pset.rules) == 0
	msg := sprintf("[%s] FAIL-OPEN VIOLATION: policy set cannot be empty", [pset.policy_set])
}

# Deny any->any pass rules
deny contains msg if {
	some pset in input.policy_sets
	some rule in pset.rules
	rule.action == "pass"
	lower(rule.source_resolved) == "any"
	lower(rule.destination_resolved) == "any"
	msg := sprintf("[%s/%s] FORBIDDEN: pass rule from any -> any violates zero-trust baseline", [pset.policy_set, rule.id])
}

# Deny pass rules to internet ('any') without explicit port restriction
deny contains msg if {
	some pset in input.policy_sets
	some rule in pset.rules
	rule.action == "pass"
	lower(rule.destination_resolved) == "any"
	lower(rule.destination_port) == "any"
	msg := sprintf("[%s/%s] FORBIDDEN: egress pass rule to 'any' must restrict destination_port", [pset.policy_set, rule.id])
}

# Deny pass rules to internet ('any') without L7 SNI or HTTP host restriction
deny contains msg if {
	some pset in input.policy_sets
	some rule in pset.rules
	rule.action == "pass"
	lower(rule.destination_resolved) == "any"
	count(rule.tls_sni) == 0
	count(rule.http_host) == 0
	msg := sprintf("[%s/%s] FORBIDDEN: internet egress pass rule must restrict tls_sni or http_host", [pset.policy_set, rule.id])
}

# Require logging on all drop and reject rules (PCI-DSS Req 10 / NIST AU-2)
deny contains msg if {
	some pset in input.policy_sets
	some rule in pset.rules
	rule.action in {"drop", "reject"}
	not rule.log
	msg := sprintf("[%s/%s] COMPLIANCE VIOLATION: drop/reject rules must have log=true", [pset.policy_set, rule.id])
}

# Require valid change control ticket format
deny contains msg if {
	some pset in input.policy_sets
	some rule in pset.rules
	not regex.match(`^(SEC|CHG|CAB)-[0-9]{3,6}$`, rule.metadata.change_ticket)
	msg := sprintf("[%s/%s] GOVERNANCE VIOLATION: invalid change_ticket '%s'", [pset.policy_set, rule.id, rule.metadata.change_ticket])
}

# Require compliance control tags
deny contains msg if {
	some pset in input.policy_sets
	some rule in pset.rules
	count(rule.metadata.compliance_controls) == 0
	msg := sprintf("[%s/%s] GOVERNANCE VIOLATION: compliance_controls cannot be empty", [pset.policy_set, rule.id])
}

# Require every policy set to end with a fail-closed terminal default-deny rule
deny contains msg if {
	some pset in input.policy_sets
	last_idx := count(pset.rules) - 1
	last_idx >= 0
	last := pset.rules[last_idx]
	not is_terminal_default_deny(pset, last)
	msg := sprintf("[%s] FAIL-OPEN VIOLATION: terminal rule '%s' must be a fail-closed default-deny (drop/reject ip on any ports)", [pset.policy_set, last.id])
}

# Prevent STRICT_ORDER blackholing in multi-group policies:
# Earlier priority groups (ingress, east-west) must scope their terminal deny so egress rules remain reachable.
deny contains msg if {
	count(input.policy_sets) > 1
	some pset in input.policy_sets
	object.get(pset, "direction", "") in {"north-south-ingress", "east-west"}
	last_idx := count(pset.rules) - 1
	last_idx >= 0
	last := pset.rules[last_idx]
	is_global_default_deny(last)
	msg := sprintf("[%s] STRICT_ORDER BLACKHOLE: rule '%s' uses unscoped any->any drop in a non-final policy group", [pset.policy_set, last.id])
}

# Enforce capacity budget per policy set
deny contains msg if {
	some pset in input.policy_sets
	pset.emitted_rule_count > pset.capacity_budget
	msg := sprintf("[%s] CAPACITY EXCEEDED: emitted %d rules > budget %d", [pset.policy_set, pset.emitted_rule_count, pset.capacity_budget])
}

is_global_default_deny(rule) if {
	is_ip_any_port_deny(rule)
	lower(rule.source_resolved) == "any"
	lower(rule.destination_resolved) == "any"
}

is_ip_any_port_deny(rule) if {
	rule.action in {"drop", "reject"}
	rule.protocol == "ip"
	lower(object.get(rule, "source_port", "any")) == "any"
	lower(rule.destination_port) == "any"
	count(object.get(rule, "tls_sni", [])) == 0
	count(object.get(rule, "http_host", [])) == 0
}

is_terminal_default_deny(pset, rule) if {
	object.get(pset, "direction", "") == "north-south-egress"
	is_global_default_deny(rule)
}

is_terminal_default_deny(pset, rule) if {
	object.get(pset, "direction", "") != "north-south-egress"
	is_ip_any_port_deny(rule)
}
