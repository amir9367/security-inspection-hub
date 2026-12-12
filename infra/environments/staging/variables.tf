variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "inspection_engine" {
  type    = string
  default = "anfw"
}

variable "east_west_rules_file" {
  type    = string
  default = "../../../dist/staging-rules/east-west-spoke-segmentation.rules"
}

variable "egress_rules_file" {
  type    = string
  default = "../../../dist/staging-rules/north-south-egress-controls.rules"
}

variable "ingress_rules_file" {
  type    = string
  default = "../../../dist/staging-rules/north-south-ingress-controls.rules"
}

variable "threat_intel_rules_file" {
  type    = string
  default = "../../../dist/threat-intel/threat-intel.rules"
}

variable "threat_intel_lambda_zip" {
  type    = string
  default = "../../../dist/lambda/threat-intel-bootstrap.zip"
}
