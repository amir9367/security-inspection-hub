resource "aws_vpc" "spoke" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-spoke-${var.spoke_name}"
  })
}

# CIS AWS Benchmark / PCI-DSS: Restrict default VPC security group to zero ingress/egress
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.spoke.id

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-${var.spoke_name}-default-sg-restricted"
  })
}

resource "aws_subnet" "workload" {
  for_each = { for idx, az in var.availability_zones : az => var.workload_subnet_cidrs[idx] }

  vpc_id            = aws_vpc.spoke.id
  availability_zone = each.key
  cidr_block        = each.value

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-${var.spoke_name}-workload-${each.key}"
    Tier = "private-workload"
  })
}

resource "aws_subnet" "tgw_attach" {
  for_each = { for idx, az in var.availability_zones : az => var.tgw_subnet_cidrs[idx] }

  vpc_id            = aws_vpc.spoke.id
  availability_zone = each.key
  cidr_block        = each.value

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-${var.spoke_name}-tgw-${each.key}"
    Tier = "tgw-attach"
  })
}

resource "aws_ec2_transit_gateway_vpc_attachment" "spoke" {
  transit_gateway_id                              = var.transit_gateway_id
  vpc_id                                          = aws_vpc.spoke.id
  subnet_ids                                      = [for s in aws_subnet.tgw_attach : s.id]
  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-${var.spoke_name}-tgw-attach"
  })
}

# Associate spoke with spoke-rt (all 0.0.0.0/0 forced to Inspection Hub)
resource "aws_ec2_transit_gateway_route_table_association" "spoke" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.spoke.id
  transit_gateway_route_table_id = var.spoke_route_table_id
}

# Propagate spoke CIDR ONLY into inspection-rt (never directly to other spokes!)
resource "aws_ec2_transit_gateway_route_table_propagation" "to_inspection" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.spoke.id
  transit_gateway_route_table_id = var.inspection_route_table_id
}

resource "aws_route_table" "workload" {
  vpc_id = aws_vpc.spoke.id

  route {
    cidr_block         = "0.0.0.0/0"
    transit_gateway_id = var.transit_gateway_id
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-${var.spoke_name}-workload-rt"
  })

  depends_on = [aws_ec2_transit_gateway_vpc_attachment.spoke]
}

resource "aws_route_table_association" "workload" {
  for_each       = aws_subnet.workload
  subnet_id      = each.value.id
  route_table_id = aws_route_table.workload.id
}

resource "aws_flow_log" "spoke_audit" {
  vpc_id               = aws_vpc.spoke.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${var.audit_bucket_arn}/vpc-flow-logs/${var.spoke_name}/"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-${var.spoke_name}-flow-logs"
  })
}
