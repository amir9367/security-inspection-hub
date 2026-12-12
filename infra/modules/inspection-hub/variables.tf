variable "environment" {
  type = string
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
  type = list(string)
}

variable "inspection_vpc_cidr" {
  type = string
}

variable "tgw_subnet_cidrs" {
  type = list(string)
}

variable "inspection_subnet_cidrs" {
  type = list(string)
}

variable "public_egress_subnet_cidrs" {
  type = list(string)
}

variable "spoke_cde_cidr" {
  type = string
}

variable "spoke_cde_workload_cidrs" {
  type = list(string)
}

variable "spoke_cde_tgw_cidrs" {
  type = list(string)
}

variable "spoke_app_cidr" {
  type = string
}

variable "spoke_app_workload_cidrs" {
  type = list(string)
}

variable "spoke_app_tgw_cidrs" {
  type = list(string)
}

variable "spoke_shared_cidr" {
  type = string
}

variable "spoke_shared_workload_cidrs" {
  type = list(string)
}

variable "spoke_shared_tgw_cidrs" {
  type = list(string)
}

variable "east_west_rules_string" {
  type = string
}

variable "egress_rules_string" {
  type = string
}

variable "ingress_rules_string" {
  type = string
}

variable "initial_threat_intel_rules_string" {
  type    = string
  default = "# Managed dynamically by Threat-Intel Automation\n"
}

variable "threat_intel_lambda_zip" {
  type = string
}

variable "worm_retention_mode" {
  type    = string
  default = "COMPLIANCE"
}

variable "worm_retention_days" {
  type    = number
  default = 365
}

variable "cloudwatch_retention_days" {
  type    = number
  default = 365
}

variable "delete_protection" {
  type    = bool
  default = true
}
