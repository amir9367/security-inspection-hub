data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "aws_kms_key" "audit" {
  description             = "CMK for ${var.name_prefix} Security Inspection Hub immutable audit logs & SNS"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAdmin"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudWatchLogsAndDelivery"
        Effect = "Allow"
        Principal = {
          Service = [
            "logs.${data.aws_region.current.name}.amazonaws.com",
            "delivery.logs.amazonaws.com",
            "sns.amazonaws.com"
          ]
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
      }
    ]
  })

  tags = merge(var.tags, {
    Name       = "${var.name_prefix}-audit-cmk"
    Compliance = "NIST-SC-12-AU-9"
  })
}

resource "aws_kms_alias" "audit" {
  name          = "alias/${var.name_prefix}-audit"
  target_key_id = aws_kms_key.audit.key_id
}

resource "aws_s3_bucket" "audit_logs" {
  #checkov:skip=CKV_AWS_18:This bucket is the central WORM audit log sink and cannot self-log without recursion
  #checkov:skip=CKV_AWS_144:Cross-region replication is an optional multi-region DR add-on
  #checkov:skip=CKV2_AWS_62:Audit bucket uses CloudWatch metric filters and SIEM pull rather than S3 event notifications
  bucket              = "${var.name_prefix}-audit-logs-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true

  tags = merge(var.tags, {
    Name       = "${var.name_prefix}-audit-logs"
    Compliance = "WORM-Immutable-Audit"
  })
}

resource "aws_s3_bucket_versioning" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    default_retention {
      mode = var.worm_retention_mode
      days = var.worm_retention_days
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.audit.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    id     = "regulated-7y-archive"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    transition {
      days          = 90
      storage_class = "STANDARD_IA"
    }

    transition {
      days          = 365
      storage_class = "GLACIER"
    }

    expiration {
      days = 2555
    }
  }
}

resource "aws_s3_bucket_policy" "audit_logs_tls_only" {
  bucket = aws_s3_bucket.audit_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.audit_logs.arn,
          "${aws_s3_bucket.audit_logs.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid    = "AllowLogDeliveryAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "delivery.logs.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.audit_logs.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      },
      {
        Sid    = "AllowLogDeliveryWrite"
        Effect = "Allow"
        Principal = {
          Service = "delivery.logs.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.audit_logs.arn}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "firewall_alert" {
  name              = "/sec-hub/${var.name_prefix}/firewall/alert"
  retention_in_days = var.cloudwatch_retention_days
  kms_key_id        = aws_kms_key.audit.arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "firewall_flow" {
  name              = "/sec-hub/${var.name_prefix}/firewall/flow"
  retention_in_days = var.cloudwatch_retention_days
  kms_key_id        = aws_kms_key.audit.arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "firewall_tls" {
  name              = "/sec-hub/${var.name_prefix}/firewall/tls"
  retention_in_days = var.cloudwatch_retention_days
  kms_key_id        = aws_kms_key.audit.arn
  tags              = var.tags
}

resource "aws_sns_topic" "security_alerts" {
  name              = "${var.name_prefix}-security-alerts"
  kms_master_key_id = aws_kms_key.audit.id
  tags              = var.tags
}

resource "aws_cloudwatch_log_metric_filter" "high_drop_rate" {
  name           = "${var.name_prefix}-firewall-drop-events"
  pattern        = "{ $.event.alert.action = \"blocked\" }"
  log_group_name = aws_cloudwatch_log_group.firewall_alert.name

  metric_transformation {
    name      = "FirewallBlockedEvents"
    namespace = "SecHub/${var.name_prefix}"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "firewall_drop_spike" {
  alarm_name          = "${var.name_prefix}-firewall-drop-spike"
  alarm_description   = "Triggers on unusual spike in blocked east-west or north-south traffic"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "FirewallBlockedEvents"
  namespace           = "SecHub/${var.name_prefix}"
  period              = 300
  statistic           = "Sum"
  threshold           = var.drop_spike_threshold
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
  tags                = var.tags
}
