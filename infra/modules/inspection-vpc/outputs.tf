output "vpc_id" {
  value = aws_vpc.inspection.id
}

output "vpc_cidr" {
  value = aws_vpc.inspection.cidr_block
}

output "tgw_attach_subnet_ids_by_az" {
  value = { for az, s in aws_subnet.tgw_attach : az => s.id }
}

output "inspection_subnet_ids_by_az" {
  value = { for az, s in aws_subnet.inspection : az => s.id }
}

output "public_egress_subnet_ids_by_az" {
  value = { for az, s in aws_subnet.public_egress : az => s.id }
}

output "public_egress_subnet_cidrs_by_az" {
  value = { for az, s in aws_subnet.public_egress : az => s.cidr_block }
}

output "tgw_attach_route_table_ids_by_az" {
  value = { for az, rt in aws_route_table.tgw_attach : az => rt.id }
}

output "public_egress_route_table_ids_by_az" {
  value = { for az, rt in aws_route_table.public_egress : az => rt.id }
}

output "igw_edge_route_table_id" {
  value = aws_route_table.igw_edge.id
}
