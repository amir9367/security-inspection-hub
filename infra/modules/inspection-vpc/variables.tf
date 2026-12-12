variable "name_prefix" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "spoke_supernet_cidr" {
  type        = string
  default     = "10.0.0.0/8"
  description = "Aggregate supernet covering all regulated spokes routed via TGW"
}

variable "availability_zones" {
  type = list(string)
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
