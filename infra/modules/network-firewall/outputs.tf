output "firewall_arn" {
  value = aws_networkfirewall_firewall.hub.arn
}

output "firewall_id" {
  value = aws_networkfirewall_firewall.hub.id
}

output "threat_intel_rule_group_arn" {
  value = aws_networkfirewall_rule_group.threat_intel_blocklist.arn
}

output "threat_intel_rule_group_name" {
  value = aws_networkfirewall_rule_group.threat_intel_blocklist.name
}

output "endpoint_ids_by_az" {
  description = "Map of Availability Zone to AWS Network Firewall VPC Endpoint ID"
  value = {
    for ss in aws_networkfirewall_firewall.hub.firewall_status[0].sync_states :
    ss.availability_zone => ss.attachment[0].endpoint_id
  }
}
