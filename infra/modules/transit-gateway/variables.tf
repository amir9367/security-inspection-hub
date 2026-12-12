variable "name_prefix" {
  type = string
}

variable "amazon_side_asn" {
  type    = number
  default = 64512
}

variable "tags" {
  type    = map(string)
  default = {}
}
