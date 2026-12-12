variable "name_prefix" {
  type = string
}

variable "environment" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "threat_intel_rule_group_arn" {
  type = string
}

variable "security_alerts_topic_arn" {
  type = string
}

variable "lambda_zip_path" {
  type        = string
  description = "Path to packaged Rust Lambda zip (bootstrap binary)"
}

variable "sync_schedule_expression" {
  type        = string
  default     = "rate(15 minutes)"
  description = "EventBridge schedule for automated threat-intel updates"
}

variable "tags" {
  type    = map(string)
  default = {}
}
