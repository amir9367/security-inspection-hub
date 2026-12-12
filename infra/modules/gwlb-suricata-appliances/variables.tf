variable "name_prefix" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "inspection_subnet_ids_by_az" {
  type = map(string)
}

variable "kms_key_arn" {
  type = string
}

variable "rules_bucket_name" {
  type = string
}

variable "rules_bucket_arn" {
  type = string
}

variable "rules_s3_prefix" {
  type    = string
  default = "rules/active"
}

variable "instance_type" {
  type    = string
  default = "c6i.xlarge"
}

variable "min_size" {
  type    = number
  default = 2
}

variable "desired_capacity" {
  type    = number
  default = 2
}

variable "max_size" {
  type    = number
  default = 6
}

variable "delete_protection" {
  type    = bool
  default = true
}

variable "tags" {
  type    = map(string)
  default = {}
}
