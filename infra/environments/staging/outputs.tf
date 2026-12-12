output "transit_gateway_id" {
  value = module.hub.transit_gateway_id
}

output "inspection_vpc_id" {
  value = module.hub.inspection_vpc_id
}

output "audit_bucket_name" {
  value = module.hub.audit_bucket_name
}

output "security_alerts_topic_arn" {
  value = module.hub.security_alerts_topic_arn
}

output "active_inspection_endpoints_by_az" {
  value = module.hub.active_inspection_endpoints_by_az
}
