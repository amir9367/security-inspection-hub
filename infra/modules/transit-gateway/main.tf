resource "aws_ec2_transit_gateway" "hub" {
  description                     = "${var.name_prefix} Centralized Security Inspection Hub TGW"
  amazon_side_asn                 = var.amazon_side_asn
  auto_accept_shared_attachments  = "disable"
  default_route_table_association = "disable"
  default_route_table_propagation = "disable"
  dns_support                     = "enable"
  vpn_ecmp_support                = "enable"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-tgw"
  })
}

# Associated with ALL spoke VPCs: single default route 0.0.0.0/0 -> Inspection VPC
resource "aws_ec2_transit_gateway_route_table" "spoke" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  tags = merge(var.tags, {
    Name = "${var.name_prefix}-spoke-rt"
    Role = "force-all-traffic-to-inspection"
  })
}

# Associated with Inspection VPC: receives propagated spoke CIDRs for return & east-west delivery
resource "aws_ec2_transit_gateway_route_table" "inspection" {
  transit_gateway_id = aws_ec2_transit_gateway.hub.id
  tags = merge(var.tags, {
    Name = "${var.name_prefix}-inspection-rt"
    Role = "post-inspection-delivery"
  })
}
