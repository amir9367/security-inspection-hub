# Staging environment mirrors production topology with 2 AZs and GOVERNANCE WORM mode
terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

module "hub" {
  source = "../prod"

  aws_region                 = var.aws_region
  environment                = "staging"
  inspection_engine          = var.inspection_engine
  availability_zones         = ["us-east-1a", "us-east-1b"]
  inspection_vpc_cidr        = "10.100.0.0/16"
  tgw_subnet_cidrs           = ["10.100.1.0/28", "10.100.1.16/28"]
  inspection_subnet_cidrs    = ["10.100.10.0/26", "10.100.10.64/26"]
  public_egress_subnet_cidrs = ["10.100.20.0/26", "10.100.20.64/26"]

  spoke_cde_cidr           = "10.110.0.0/16"
  spoke_cde_workload_cidrs = ["10.110.10.0/24", "10.110.11.0/24"]
  spoke_cde_tgw_cidrs      = ["10.110.1.0/28", "10.110.1.16/28"]

  spoke_app_cidr           = "10.120.0.0/16"
  spoke_app_workload_cidrs = ["10.120.10.0/24", "10.120.11.0/24"]
  spoke_app_tgw_cidrs      = ["10.120.1.0/28", "10.120.1.16/28"]

  spoke_shared_cidr           = "10.130.0.0/16"
  spoke_shared_workload_cidrs = ["10.130.10.0/24", "10.130.11.0/24"]
  spoke_shared_tgw_cidrs      = ["10.130.1.0/28", "10.130.1.16/28"]

  worm_retention_mode = "GOVERNANCE"
  worm_retention_days = 30
  delete_protection   = false
}
