variable "name_prefix" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "inspection_subnet_ids_by_az" {
  type = map(string)
}

variable "kms_key_arn" {
  type = string
}

variable "audit_bucket_name" {
  type = string
}

variable "alert_log_group_name" {
  type = string
}

variable "tls_log_group_name" {
  type = string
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

variable "east_west_capacity" {
  type    = number
  default = 500
}

variable "egress_capacity" {
  type    = number
  default = 500
}

variable "ingress_capacity" {
  type    = number
  default = 300
}

variable "threat_intel_capacity" {
  type    = number
  default = 3000
}

variable "tls_inspection_configuration_arn" {
  type    = string
  default = null
}

variable "delete_protection" {
  type    = bool
  default = true
}

variable "tags" {
  type    = map(string)
  default = {}
}
