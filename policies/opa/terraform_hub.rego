package seclub.terraform_hub

import rego.v1

# Enforce Transit Gateway strict route isolation (zero implicit spoke-to-spoke routing)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_ec2_transit_gateway"
	after := rc.change.after
	after != null
	after.default_route_table_association != "disable"
	msg := sprintf("%s must set default_route_table_association = 'disable' to prevent hub bypass", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_ec2_transit_gateway"
	after := rc.change.after
	after != null
	after.default_route_table_propagation != "disable"
	msg := sprintf("%s must set default_route_table_propagation = 'disable' to prevent hub bypass", [rc.address])
}

# Enforce TGW Appliance Mode on Inspection VPC attachment (symmetric stateful flows across AZs)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_ec2_transit_gateway_vpc_attachment"
	contains(lower(rc.address), "inspection")
	after := rc.change.after
	after != null
	after.appliance_mode_support != "enable"
	msg := sprintf("%s MUST enable appliance_mode_support = 'enable' for stateful symmetry", [rc.address])
}

# Enforce KMS CMK key rotation (NIST SC-12 / PCI-DSS 3.6)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_kms_key"
	after := rc.change.after
	after != null
	after.enable_key_rotation != true
	msg := sprintf("%s must set enable_key_rotation = true", [rc.address])
}

# Enforce WORM S3 Object Lock on security audit buckets (NIST AU-9 / PCI-DSS 10.3)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	contains(lower(rc.address), "audit")
	after := rc.change.after
	after != null
	after.object_lock_enabled != true
	msg := sprintf("%s must enable object_lock_enabled = true for immutable audit retention", [rc.address])
}

# Enforce IMDSv2 on GWLB Suricata firewall appliance launch templates (including missing metadata_options)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	after := rc.change.after
	after != null
	count(object.get(after, "metadata_options", [])) == 0
	msg := sprintf("%s must define metadata_options requiring IMDSv2 (http_tokens = 'required')", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_launch_template"
	after := rc.change.after
	after != null
	some mo in after.metadata_options
	mo.http_tokens != "required"
	msg := sprintf("%s must require IMDSv2 (http_tokens = 'required')", [rc.address])
}

# Forbid public SSH (22) or RDP (3389) in any security group rule
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	after := rc.change.after
	after != null
	after.cidr_ipv4 == "0.0.0.0/0"
	after.from_port <= 22
	after.to_port >= 22
	msg := sprintf("%s forbids public SSH (0.0.0.0/0:22); use AWS SSM Session Manager", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	after := rc.change.after
	after != null
	after.cidr_ipv4 == "0.0.0.0/0"
	after.from_port <= 3389
	after.to_port >= 3389
	msg := sprintf("%s forbids public RDP (0.0.0.0/0:3389)", [rc.address])
}
