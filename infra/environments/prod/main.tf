terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }

  # Configure remote encrypted S3 + DynamoDB state locking before production apply
  # backend "s3" {
  #   bucket         = "sec-hub-prod-tfstate"
  #   key            = "inspection-hub/prod/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "sec-hub-prod-tflock"
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "centralized-security-inspection-hub"
      Environment = var.environment
      ManagedBy   = "terraform-gitops"
      Compliance  = "NIST-800-53-PCI-DSS-4.0-SOC2"
    }
  }
}

module "hub" {
  source = "../../modules/inspection-hub"

  environment                = var.environment
  inspection_engine          = var.inspection_engine
  availability_zones         = var.availability_zones
  inspection_vpc_cidr        = var.inspection_vpc_cidr
  tgw_subnet_cidrs           = var.tgw_subnet_cidrs
  inspection_subnet_cidrs    = var.inspection_subnet_cidrs
  public_egress_subnet_cidrs = var.public_egress_subnet_cidrs

  spoke_cde_cidr           = var.spoke_cde_cidr
  spoke_cde_workload_cidrs = var.spoke_cde_workload_cidrs
  spoke_cde_tgw_cidrs      = var.spoke_cde_tgw_cidrs

  spoke_app_cidr           = var.spoke_app_cidr
  spoke_app_workload_cidrs = var.spoke_app_workload_cidrs
  spoke_app_tgw_cidrs      = var.spoke_app_tgw_cidrs

  spoke_shared_cidr           = var.spoke_shared_cidr
  spoke_shared_workload_cidrs = var.spoke_shared_workload_cidrs
  spoke_shared_tgw_cidrs      = var.spoke_shared_tgw_cidrs

  east_west_rules_string            = file(var.east_west_rules_file)
  egress_rules_string               = file(var.egress_rules_file)
  ingress_rules_string              = file(var.ingress_rules_file)
  initial_threat_intel_rules_string = file(var.threat_intel_rules_file)
  threat_intel_lambda_zip           = var.threat_intel_lambda_zip

  worm_retention_mode       = var.worm_retention_mode
  worm_retention_days       = var.worm_retention_days
  cloudwatch_retention_days = 365
  delete_protection         = var.delete_protection
}
