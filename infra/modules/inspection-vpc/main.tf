resource "aws_vpc" "inspection" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-vpc"
    Role = "centralized-security-inspection-hub"
  })
}

# CIS AWS Benchmark / PCI-DSS: Restrict default VPC security group to zero ingress/egress
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.inspection.id

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-default-sg-restricted"
  })
}

resource "aws_internet_gateway" "inspection" {
  vpc_id = aws_vpc.inspection.id
  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-igw"
  })
}

resource "aws_subnet" "tgw_attach" {
  for_each = { for idx, az in var.availability_zones : az => var.tgw_subnet_cidrs[idx] }

  vpc_id            = aws_vpc.inspection.id
  availability_zone = each.key
  cidr_block        = each.value

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-tgw-attach-${each.key}"
    Tier = "tgw-attach"
  })
}

resource "aws_subnet" "inspection" {
  for_each = { for idx, az in var.availability_zones : az => var.inspection_subnet_cidrs[idx] }

  vpc_id            = aws_vpc.inspection.id
  availability_zone = each.key
  cidr_block        = each.value

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-${each.key}"
    Tier = "firewall-inspection"
  })
}

resource "aws_subnet" "public_egress" {
  for_each = { for idx, az in var.availability_zones : az => var.public_egress_subnet_cidrs[idx] }

  vpc_id                  = aws_vpc.inspection.id
  availability_zone       = each.key
  cidr_block              = each.value
  map_public_ip_on_launch = false

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-public-egress-${each.key}"
    Tier = "public-egress"
  })
}

resource "aws_eip" "nat" {
  for_each = aws_subnet.public_egress
  domain   = "vpc"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-nat-eip-${each.key}"
  })
}

resource "aws_nat_gateway" "egress" {
  for_each      = aws_subnet.public_egress
  allocation_id = aws_eip.nat[each.key].id
  subnet_id     = each.value.id

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-nat-${each.key}"
  })

  depends_on = [aws_internet_gateway.inspection]
}

# CRITICAL: Appliance Mode MUST be enabled for stateful cross-AZ east-west & north-south symmetry!
resource "aws_ec2_transit_gateway_vpc_attachment" "inspection" {
  transit_gateway_id                              = var.transit_gateway_id
  vpc_id                                          = aws_vpc.inspection.id
  subnet_ids                                      = [for s in aws_subnet.tgw_attach : s.id]
  appliance_mode_support                          = "enable"
  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-tgw-attach"
  })
}

resource "aws_ec2_transit_gateway_route_table_association" "inspection" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.inspection.id
  transit_gateway_route_table_id = var.inspection_route_table_id
}

# Force ALL spoke traffic (east-west & north-south egress) to the Inspection Hub
resource "aws_ec2_transit_gateway_route" "spokes_to_inspection" {
  destination_cidr_block         = "0.0.0.0/0"
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.inspection.id
  transit_gateway_route_table_id = var.spoke_route_table_id
}

# Per-AZ route tables (firewall endpoint routes wired by root composition to avoid cycles)
resource "aws_route_table" "tgw_attach" {
  for_each = aws_subnet.tgw_attach
  vpc_id   = aws_vpc.inspection.id
  tags = merge(var.tags, {
    Name = "${var.name_prefix}-tgw-attach-rt-${each.key}"
  })
}

resource "aws_route_table_association" "tgw_attach" {
  for_each       = aws_subnet.tgw_attach
  subnet_id      = each.value.id
  route_table_id = aws_route_table.tgw_attach[each.key].id
}

resource "aws_route_table" "inspection" {
  for_each = aws_subnet.inspection
  vpc_id   = aws_vpc.inspection.id

  # Post-inspection internet egress goes through local AZ NAT Gateway
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.egress[each.key].id
  }

  # Post-inspection spoke-destined traffic returns to Transit Gateway (inspection-rt)
  route {
    cidr_block         = var.spoke_supernet_cidr
    transit_gateway_id = var.transit_gateway_id
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-rt-${each.key}"
  })

  depends_on = [aws_ec2_transit_gateway_vpc_attachment.inspection]
}

resource "aws_route_table_association" "inspection" {
  for_each       = aws_subnet.inspection
  subnet_id      = each.value.id
  route_table_id = aws_route_table.inspection[each.key].id
}

resource "aws_route_table" "public_egress" {
  for_each = aws_subnet.public_egress
  vpc_id   = aws_vpc.inspection.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.inspection.id
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-public-egress-rt-${each.key}"
  })
}

resource "aws_route_table_association" "public_egress" {
  for_each       = aws_subnet.public_egress
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public_egress[each.key].id
}

# IGW Edge Route Table for symmetric North-South Inbound inspection
resource "aws_route_table" "igw_edge" {
  vpc_id = aws_vpc.inspection.id
  tags = merge(var.tags, {
    Name = "${var.name_prefix}-igw-edge-ingress-rt"
  })
}

resource "aws_route_table_association" "igw_edge" {
  gateway_id     = aws_internet_gateway.inspection.id
  route_table_id = aws_route_table.igw_edge.id
}

resource "aws_flow_log" "inspection_audit" {
  vpc_id               = aws_vpc.inspection.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${var.audit_bucket_arn}/vpc-flow-logs/inspection-hub/"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-flow-logs"
  })
}
