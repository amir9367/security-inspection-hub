variable "name_prefix" {
  type        = string
  description = "Prefix for security logging resources"
}

variable "worm_retention_mode" {
  type        = string
  default     = "GOVERNANCE"
  description = "S3 Object Lock retention mode: GOVERNANCE (staging) or COMPLIANCE (prod)"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.worm_retention_mode)
    error_message = "worm_retention_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "worm_retention_days" {
  type        = number
  default     = 365
  description = "Immutable WORM lock duration in days"
}

variable "cloudwatch_retention_days" {
  type        = number
  default     = 365
  description = "Hot retention window in CloudWatch Logs"
}

variable "drop_spike_threshold" {
  type        = number
  default     = 500
  description = "Blocked events per 5-minute window before alerting SecOps"
}

variable "tags" {
  type    = map(string)
  default = {}
}
