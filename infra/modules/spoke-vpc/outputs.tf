output "vpc_id" {
  value = aws_vpc.spoke.id
}

output "workload_subnet_ids" {
  value = [for s in aws_subnet.workload : s.id]
}

output "tgw_attachment_id" {
  value = aws_ec2_transit_gateway_vpc_attachment.spoke.id
}
