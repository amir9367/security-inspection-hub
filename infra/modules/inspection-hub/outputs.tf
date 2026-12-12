output "transit_gateway_id" {
  value = module.transit_gateway.transit_gateway_id
}

output "inspection_vpc_id" {
  value = module.inspection_vpc.vpc_id
}

output "audit_bucket_name" {
  value = module.security_logging.audit_bucket_name
}

output "security_alerts_topic_arn" {
  value = module.security_logging.security_alerts_topic_arn
}

output "active_inspection_endpoints_by_az" {
  value = local.active_endpoints_by_az
}
