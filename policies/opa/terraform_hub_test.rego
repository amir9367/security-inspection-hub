package seclub.terraform_hub_test

import data.seclub.terraform_hub
import rego.v1

test_compliant_hub_plan_passes if {
	res := terraform_hub.deny with input as {
		"resource_changes": [
			{
				"address": "module.hub.module.transit_gateway.aws_ec2_transit_gateway.hub",
				"type": "aws_ec2_transit_gateway",
				"change": {"after": {
					"default_route_table_association": "disable",
					"default_route_table_propagation": "disable",
				}},
			},
			{
				"address": "module.hub.module.inspection_vpc.aws_ec2_transit_gateway_vpc_attachment.inspection",
				"type": "aws_ec2_transit_gateway_vpc_attachment",
				"change": {"after": {
					"appliance_mode_support": "enable",
				}},
			},
			{
				"address": "module.hub.module.security_logging.aws_kms_key.audit",
				"type": "aws_kms_key",
				"change": {"after": {"enable_key_rotation": true}},
			},
			{
				"address": "module.hub.module.security_logging.aws_s3_bucket.audit_logs",
				"type": "aws_s3_bucket",
				"change": {"after": {"object_lock_enabled": true}},
			},
			{
				"address": "module.hub.module.gwlb_suricata[0].aws_launch_template.suricata",
				"type": "aws_launch_template",
				"change": {"after": {"metadata_options": [{"http_tokens": "required"}]}},
			},
		],
	}
	count(res) == 0
}

test_disabled_appliance_mode_fails if {
	res := terraform_hub.deny with input as {
		"resource_changes": [
			{
				"address": "module.hub.module.inspection_vpc.aws_ec2_transit_gateway_vpc_attachment.inspection",
				"type": "aws_ec2_transit_gateway_vpc_attachment",
				"change": {"after": {
					"appliance_mode_support": "disable",
				}},
			},
		],
	}
	count(res) == 1
}

test_missing_metadata_options_fails if {
	res := terraform_hub.deny with input as {
		"resource_changes": [
			{
				"address": "module.hub.module.gwlb_suricata[0].aws_launch_template.suricata",
				"type": "aws_launch_template",
				"change": {"after": {}},
			},
		],
	}
	count(res) == 1
}

test_delete_resource_change_ignored if {
	res := terraform_hub.deny with input as {
		"resource_changes": [
			{
				"address": "module.hub.module.gwlb_suricata[0].aws_launch_template.suricata",
				"type": "aws_launch_template",
				"change": {"after": null},
			},
		],
	}
	count(res) == 0
}
