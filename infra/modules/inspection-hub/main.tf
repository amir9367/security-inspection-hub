locals {
  name_prefix = "sechub-${var.environment}"
  use_anfw    = contains(["anfw", "dual_layer"], var.inspection_engine)
  use_gwlb    = contains(["gwlb_suricata", "dual_layer"], var.inspection_engine)

  common_tags = {
    Project     = "centralized-security-inspection-hub"
    Environment = var.environment
    ManagedBy   = "terraform-gitops"
    Compliance  = "NIST-800-53-PCI-DSS-4.0-SOC2"
  }

  # Primary per-AZ inspection endpoint used by TGW-attach, NAT return, and IGW edge routes
  active_endpoints_by_az = var.inspection_engine == "gwlb_suricata" ? (
    module.gwlb_suricata[0].endpoint_ids_by_az
  ) : module.network_firewall[0].endpoint_ids_by_az
}

module "security_logging" {
  source = "../security-logging"

  name_prefix               = local.name_prefix
  worm_retention_mode       = var.worm_retention_mode
  worm_retention_days       = var.worm_retention_days
  cloudwatch_retention_days = var.cloudwatch_retention_days
  tags                      = local.common_tags
}

module "transit_gateway" {
  source = "../transit-gateway"

  name_prefix     = local.name_prefix
  amazon_side_asn = 64512
  tags            = local.common_tags
}

module "inspection_vpc" {
  source = "../inspection-vpc"

  name_prefix                = local.name_prefix
  vpc_cidr                   = var.inspection_vpc_cidr
  spoke_supernet_cidr        = "10.0.0.0/8"
  availability_zones         = var.availability_zones
  tgw_subnet_cidrs           = var.tgw_subnet_cidrs
  inspection_subnet_cidrs    = var.inspection_subnet_cidrs
  public_egress_subnet_cidrs = var.public_egress_subnet_cidrs
  transit_gateway_id         = module.transit_gateway.transit_gateway_id
  spoke_route_table_id       = module.transit_gateway.spoke_route_table_id
  inspection_route_table_id  = module.transit_gateway.inspection_route_table_id
  audit_bucket_arn           = module.security_logging.audit_bucket_arn
  tags                       = local.common_tags
}

module "network_firewall" {
  count  = local.use_anfw ? 1 : 0
  source = "../network-firewall"

  name_prefix                       = local.name_prefix
  vpc_id                            = module.inspection_vpc.vpc_id
  inspection_subnet_ids_by_az       = module.inspection_vpc.inspection_subnet_ids_by_az
  kms_key_arn                       = module.security_logging.kms_key_arn
  audit_bucket_name                 = module.security_logging.audit_bucket_name
  alert_log_group_name              = module.security_logging.alert_log_group_name
  tls_log_group_name                = module.security_logging.tls_log_group_name
  east_west_rules_string            = var.east_west_rules_string
  egress_rules_string               = var.egress_rules_string
  ingress_rules_string              = var.ingress_rules_string
  initial_threat_intel_rules_string = var.initial_threat_intel_rules_string
  delete_protection                 = var.delete_protection
  tags                              = local.common_tags
}

module "threat_intel_automation" {
  count  = local.use_anfw ? 1 : 0
  source = "../threat-intel-automation"

  name_prefix                 = local.name_prefix
  environment                 = var.environment
  kms_key_arn                 = module.security_logging.kms_key_arn
  threat_intel_rule_group_arn = module.network_firewall[0].threat_intel_rule_group_arn
  security_alerts_topic_arn   = module.security_logging.security_alerts_topic_arn
  lambda_zip_path             = var.threat_intel_lambda_zip
  sync_schedule_expression    = "rate(15 minutes)"
  tags                        = local.common_tags
}

module "gwlb_suricata" {
  count  = local.use_gwlb ? 1 : 0
  source = "../gwlb-suricata-appliances"

  name_prefix                 = local.name_prefix
  vpc_id                      = module.inspection_vpc.vpc_id
  vpc_cidr                    = module.inspection_vpc.vpc_cidr
  inspection_subnet_ids_by_az = module.inspection_vpc.inspection_subnet_ids_by_az
  kms_key_arn                 = module.security_logging.kms_key_arn
  rules_bucket_name           = local.use_anfw ? module.threat_intel_automation[0].artifact_bucket_name : module.security_logging.audit_bucket_name
  rules_bucket_arn            = local.use_anfw ? module.threat_intel_automation[0].artifact_bucket_arn : module.security_logging.audit_bucket_arn
  min_size                    = length(var.availability_zones)
  desired_capacity            = length(var.availability_zones)
  max_size                    = length(var.availability_zones) * 2
  delete_protection           = var.delete_protection
  tags                        = local.common_tags
}

# Symmetric per-AZ Inspection Hub route wiring:
# 1) TGW-attach subnets -> Local AZ Firewall/GWLB Endpoint (all east-west & egress)
resource "aws_route" "tgw_attach_to_inspection" {
  for_each               = module.inspection_vpc.tgw_attach_route_table_ids_by_az
  route_table_id         = each.value
  destination_cidr_block = "0.0.0.0/0"
  vpc_endpoint_id        = local.active_endpoints_by_az[each.key]
}

# 2) Public-egress subnets -> Local AZ Firewall/GWLB Endpoint for return traffic to spokes
resource "aws_route" "public_egress_return_to_inspection" {
  for_each               = module.inspection_vpc.public_egress_route_table_ids_by_az
  route_table_id         = each.value
  destination_cidr_block = "10.0.0.0/8"
  vpc_endpoint_id        = local.active_endpoints_by_az[each.key]
}

# 3) IGW Edge Route Table -> Local AZ Firewall/GWLB Endpoint for North-South Ingress
resource "aws_route" "igw_edge_to_inspection" {
  for_each               = module.inspection_vpc.public_egress_subnet_cidrs_by_az
  route_table_id         = module.inspection_vpc.igw_edge_route_table_id
  destination_cidr_block = each.value
  vpc_endpoint_id        = local.active_endpoints_by_az[each.key]
}

# Regulated Workload Spokes (Zero direct internet; 100% routed via TGW -> Inspection Hub)
module "spoke_cde" {
  source = "../spoke-vpc"

  name_prefix               = local.name_prefix
  spoke_name                = "cde"
  vpc_cidr                  = var.spoke_cde_cidr
  availability_zones        = var.availability_zones
  workload_subnet_cidrs     = var.spoke_cde_workload_cidrs
  tgw_subnet_cidrs          = var.spoke_cde_tgw_cidrs
  transit_gateway_id        = module.transit_gateway.transit_gateway_id
  spoke_route_table_id      = module.transit_gateway.spoke_route_table_id
  inspection_route_table_id = module.transit_gateway.inspection_route_table_id
  audit_bucket_arn          = module.security_logging.audit_bucket_arn
  tags                      = merge(local.common_tags, { DataClass = "PCI-CDE" })
}

module "spoke_app" {
  source = "../spoke-vpc"

  name_prefix               = local.name_prefix
  spoke_name                = "app"
  vpc_cidr                  = var.spoke_app_cidr
  availability_zones        = var.availability_zones
  workload_subnet_cidrs     = var.spoke_app_workload_cidrs
  tgw_subnet_cidrs          = var.spoke_app_tgw_cidrs
  transit_gateway_id        = module.transit_gateway.transit_gateway_id
  spoke_route_table_id      = module.transit_gateway.spoke_route_table_id
  inspection_route_table_id = module.transit_gateway.inspection_route_table_id
  audit_bucket_arn          = module.security_logging.audit_bucket_arn
  tags                      = merge(local.common_tags, { DataClass = "Confidential" })
}

module "spoke_shared" {
  source = "../spoke-vpc"

  name_prefix               = local.name_prefix
  spoke_name                = "shared"
  vpc_cidr                  = var.spoke_shared_cidr
  availability_zones        = var.availability_zones
  workload_subnet_cidrs     = var.spoke_shared_workload_cidrs
  tgw_subnet_cidrs          = var.spoke_shared_tgw_cidrs
  transit_gateway_id        = module.transit_gateway.transit_gateway_id
  spoke_route_table_id      = module.transit_gateway.spoke_route_table_id
  inspection_route_table_id = module.transit_gateway.inspection_route_table_id
  audit_bucket_arn          = module.security_logging.audit_bucket_arn
  tags                      = merge(local.common_tags, { DataClass = "Internal" })
}
