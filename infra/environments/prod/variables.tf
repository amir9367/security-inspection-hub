variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type    = string
  default = "prod"
}

variable "inspection_engine" {
  type        = string
  default     = "dual_layer"
  description = "Inspection data plane: anfw | gwlb_suricata | dual_layer"

  validation {
    condition     = contains(["anfw", "gwlb_suricata", "dual_layer"], var.inspection_engine)
    error_message = "inspection_engine must be one of: anfw, gwlb_suricata, dual_layer."
  }
}

variable "availability_zones" {
  type    = list(string)
  default = ["us-east-1a", "us-east-1b", "us-east-1c"]
}

variable "inspection_vpc_cidr" {
  type    = string
  default = "10.0.0.0/16"
}

variable "tgw_subnet_cidrs" {
  type    = list(string)
  default = ["10.0.1.0/28", "10.0.1.16/28", "10.0.1.32/28"]
}

variable "inspection_subnet_cidrs" {
  type    = list(string)
  default = ["10.0.10.0/26", "10.0.10.64/26", "10.0.10.128/26"]
}

variable "public_egress_subnet_cidrs" {
  type    = list(string)
  default = ["10.0.20.0/26", "10.0.20.64/26", "10.0.20.128/26"]
}

variable "spoke_cde_cidr" {
  type    = string
  default = "10.10.0.0/16"
}

variable "spoke_cde_workload_cidrs" {
  type    = list(string)
  default = ["10.10.10.0/24", "10.10.11.0/24", "10.10.12.0/24"]
}

variable "spoke_cde_tgw_cidrs" {
  type    = list(string)
  default = ["10.10.1.0/28", "10.10.1.16/28", "10.10.1.32/28"]
}

variable "spoke_app_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "spoke_app_workload_cidrs" {
  type    = list(string)
  default = ["10.20.10.0/24", "10.20.11.0/24", "10.20.12.0/24"]
}

variable "spoke_app_tgw_cidrs" {
  type    = list(string)
  default = ["10.20.1.0/28", "10.20.1.16/28", "10.20.1.32/28"]
}

variable "spoke_shared_cidr" {
  type    = string
  default = "10.30.0.0/16"
}

variable "spoke_shared_workload_cidrs" {
  type    = list(string)
  default = ["10.30.10.0/24", "10.30.11.0/24", "10.30.12.0/24"]
}

variable "spoke_shared_tgw_cidrs" {
  type    = list(string)
  default = ["10.30.1.0/28", "10.30.1.16/28", "10.30.1.32/28"]
}

variable "east_west_rules_file" {
  type    = string
  default = "../../../dist/prod-rules/east-west-spoke-segmentation.rules"
}

variable "egress_rules_file" {
  type    = string
  default = "../../../dist/prod-rules/north-south-egress-controls.rules"
}

variable "ingress_rules_file" {
  type    = string
  default = "../../../dist/prod-rules/north-south-ingress-controls.rules"
}

variable "threat_intel_rules_file" {
  type    = string
  default = "../../../dist/threat-intel/threat-intel.rules"
}

variable "threat_intel_lambda_zip" {
  type    = string
  default = "../../../dist/lambda/threat-intel-bootstrap.zip"
}

variable "worm_retention_mode" {
  type    = string
  default = "COMPLIANCE"
}

variable "worm_retention_days" {
  type    = number
  default = 365
}

variable "delete_protection" {
  type    = bool
  default = true
}
