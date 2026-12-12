package seclub.terraform_hub_test

import rego.v1
import data.seclub.terraform_hub

test_compliant_hub_plan_passes if {
    res := terraform_hub.deny with input as {
        "resource_changes": [
            {
                "address": "module.transit_gateway.aws_ec2_transit_gateway.hub",
                "type": "aws_ec2_transit_gateway",
                "change": {"after": {
                    "default_route_table_association": "disable",
                    "default_route_table_propagation": "disable"
                }}
            },
            {
                "address": "module.inspection_vpc.aws_ec2_transit_gateway_vpc_attachment.inspection",
                "type": "aws_ec2_transit_gateway_vpc_attachment",
                "change": {"after": {
                    "appliance_mode_support": "enable"
                }}
            },
            {
                "address": "module.security_logging.aws_kms_key.audit",
                "type": "aws_kms_key",
                "change": {"after": {"enable_key_rotation": true}}
            },
            {
                "address": "module.security_logging.aws_s3_bucket.audit_logs",
                "type": "aws_s3_bucket",
                "change": {"after": {"object_lock_enabled": true}}
            }
        ]
    }
    count(res) == 0
}

test_disabled_appliance_mode_fails if {
    res := terraform_hub.deny with input as {
        "resource_changes": [
            {
                "address": "module.inspection_vpc.aws_ec2_transit_gateway_vpc_attachment.inspection",
                "type": "aws_ec2_transit_gateway_vpc_attachment",
                "change": {"after": {
                    "appliance_mode_support": "disable"
                }}
            }
        ]
    }
    count(res) == 1
}
