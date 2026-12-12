output "transit_gateway_id" {
  value = aws_ec2_transit_gateway.hub.id
}

output "transit_gateway_arn" {
  value = aws_ec2_transit_gateway.hub.arn
}

output "spoke_route_table_id" {
  value = aws_ec2_transit_gateway_route_table.spoke.id
}

output "inspection_route_table_id" {
  value = aws_ec2_transit_gateway_route_table.inspection.id
}
