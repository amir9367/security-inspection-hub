variable "name_prefix" {
  type = string
}

variable "spoke_name" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "availability_zones" {
  type = list(string)
}

variable "workload_subnet_cidrs" {
  type = list(string)
}

variable "tgw_subnet_cidrs" {
  type = list(string)
}

variable "transit_gateway_id" {
  type = string
}

variable "spoke_route_table_id" {
  type = string
}

variable "inspection_route_table_id" {
  type = string
}

variable "audit_bucket_arn" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}
