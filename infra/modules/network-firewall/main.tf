resource "aws_networkfirewall_rule_group" "gitops_east_west" {
  capacity    = var.east_west_capacity
  name        = "${var.name_prefix}-gitops-east-west"
  type        = "STATEFUL"
  description = "GitOps-managed East-West zero-trust spoke segmentation rules (STRICT_ORDER)"

  encryption_configuration {
    key_id = var.kms_key_arn
    type   = "CUSTOMER_KMS"
  }

  rule_group {
    rules_source {
      rules_string = var.east_west_rules_string
    }
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_rule_group" "gitops_egress" {
  capacity    = var.egress_capacity
  name        = "${var.name_prefix}-gitops-egress"
  type        = "STATEFUL"
  description = "GitOps-managed North-South outbound egress rules (STRICT_ORDER)"

  encryption_configuration {
    key_id = var.kms_key_arn
    type   = "CUSTOMER_KMS"
  }

  rule_group {
    rules_source {
      rules_string = var.egress_rules_string
    }
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_rule_group" "gitops_ingress" {
  capacity    = var.ingress_capacity
  name        = "${var.name_prefix}-gitops-ingress"
  type        = "STATEFUL"
  description = "GitOps-managed North-South inbound edge rules (STRICT_ORDER)"

  encryption_configuration {
    key_id = var.kms_key_arn
    type   = "CUSTOMER_KMS"
  }

  rule_group {
    rules_source {
      rules_string = var.ingress_rules_string
    }
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  tags = var.tags
}

# Dedicated dynamic rule group updated out-of-band by Automated Threat-Intel Lambda
resource "aws_networkfirewall_rule_group" "threat_intel_blocklist" {
  capacity    = var.threat_intel_capacity
  name        = "${var.name_prefix}-threat-intel-blocklist"
  type        = "STATEFUL"
  description = "Automated Threat-Intelligence IP & Domain Blocklist (priority 1)"

  encryption_configuration {
    key_id = var.kms_key_arn
    type   = "CUSTOMER_KMS"
  }

  rule_group {
    rules_source {
      rules_string = var.initial_threat_intel_rules_string
    }
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }

  lifecycle {
    ignore_changes = [rule_group[0].rules_source[0].rules_string]
  }

  tags = merge(var.tags, {
    ManagedBy = "automated-threat-intel-pipeline"
  })
}

resource "aws_networkfirewall_firewall_policy" "hub" {
  name        = "${var.name_prefix}-hub-policy"
  description = "Centralized Inspection Hub Strict-Order Fail-Closed Policy"

  encryption_configuration {
    key_id = var.kms_key_arn
    type   = "CUSTOMER_KMS"
  }

  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:drop"]

    stateful_engine_options {
      rule_order              = "STRICT_ORDER"
      stream_exception_policy = "DROP"
    }

    stateful_default_actions = [
      "aws:drop_strict",
      "aws:alert_strict"
    ]

    # Priority 1: Threat-Intel Blocklist evaluated FIRST before any allow rule
    stateful_rule_group_reference {
      priority     = 10
      resource_arn = aws_networkfirewall_rule_group.threat_intel_blocklist.arn
    }

    # Priority 2: North-South Ingress rules
    stateful_rule_group_reference {
      priority     = 20
      resource_arn = aws_networkfirewall_rule_group.gitops_ingress.arn
    }

    # Priority 3: East-West Spoke Segmentation rules
    stateful_rule_group_reference {
      priority     = 30
      resource_arn = aws_networkfirewall_rule_group.gitops_east_west.arn
    }

    # Priority 4: North-South Egress rules
    stateful_rule_group_reference {
      priority     = 40
      resource_arn = aws_networkfirewall_rule_group.gitops_egress.arn
    }

    tls_inspection_configuration_arn = var.tls_inspection_configuration_arn
  }

  tags = var.tags
}

resource "aws_networkfirewall_firewall" "hub" {
  #checkov:skip=CKV_AWS_344:Deletion protection is enabled by default and in production; intentionally configurable for ephemeral staging
  name                              = "${var.name_prefix}-network-firewall"
  firewall_policy_arn               = aws_networkfirewall_firewall_policy.hub.arn
  vpc_id                            = var.vpc_id
  delete_protection                 = var.delete_protection
  firewall_policy_change_protection = var.delete_protection
  subnet_change_protection          = var.delete_protection

  encryption_configuration {
    key_id = var.kms_key_arn
    type   = "CUSTOMER_KMS"
  }

  dynamic "subnet_mapping" {
    for_each = var.inspection_subnet_ids_by_az
    content {
      subnet_id = subnet_mapping.value
    }
  }

  tags = var.tags
}

resource "aws_networkfirewall_logging_configuration" "hub" {
  firewall_arn = aws_networkfirewall_firewall.hub.arn

  logging_configuration {
    log_destination_config {
      log_destination = {
        logGroup = var.alert_log_group_name
      }
      log_destination_type = "CloudWatchLogs"
      log_type             = "ALERT"
    }

    log_destination_config {
      log_destination = {
        bucketName = var.audit_bucket_name
        prefix     = "network-firewall/flow"
      }
      log_destination_type = "S3"
      log_type             = "FLOW"
    }

    dynamic "log_destination_config" {
      for_each = var.tls_inspection_configuration_arn != null ? [1] : []
      content {
        log_destination = {
          logGroup = var.tls_log_group_name
        }
        log_destination_type = "CloudWatchLogs"
        log_type             = "TLS"
      }
    }
  }
}
