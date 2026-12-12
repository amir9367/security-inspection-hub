output "gwlb_arn" {
  value = aws_lb.gwlb.arn
}

output "endpoint_service_name" {
  value = aws_vpc_endpoint_service.gwlb.service_name
}

output "endpoint_ids_by_az" {
  description = "Map of Availability Zone to GWLB VPC Endpoint ID"
  value       = { for az, ep in aws_vpc_endpoint.gwlb_per_az : az => ep.id }
}
