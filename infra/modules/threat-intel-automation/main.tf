data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "aws_s3_bucket" "threat_intel_artifacts" {
  #checkov:skip=CKV_AWS_18:Artifact snapshot bucket access is audited via CloudTrail data events and KMS key policy
  #checkov:skip=CKV_AWS_144:Cross-region replication is an optional multi-region DR add-on
  #checkov:skip=CKV2_AWS_62:Rule sync is driven by EventBridge Scheduler rather than S3 event notifications
  bucket = "${var.name_prefix}-ti-artifacts-${data.aws_caller_identity.current.account_id}"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-ti-artifacts"
  })
}

resource "aws_s3_bucket_versioning" "threat_intel_artifacts" {
  bucket = aws_s3_bucket.threat_intel_artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "threat_intel_artifacts" {
  bucket = aws_s3_bucket.threat_intel_artifacts.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = var.kms_key_arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "threat_intel_artifacts" {
  bucket                  = aws_s3_bucket.threat_intel_artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "threat_intel_artifacts" {
  bucket = aws_s3_bucket.threat_intel_artifacts.id

  rule {
    id     = "expire-old-snapshots-and-multipart"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

resource "aws_s3_bucket_policy" "threat_intel_artifacts_tls_only" {
  bucket = aws_s3_bucket.threat_intel_artifacts.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.threat_intel_artifacts.arn,
          "${aws_s3_bucket.threat_intel_artifacts.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "dlq" {
  name              = "${var.name_prefix}-ti-sync-dlq"
  kms_master_key_id = var.kms_key_arn
  tags              = var.tags
}

resource "aws_iam_role" "ti_lambda" {
  name = "${var.name_prefix}-threat-intel-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.tags
}

# Least-privilege policy: scoped strictly to the single Threat-Intel Rule Group ARN & artifact bucket
resource "aws_iam_role_policy" "ti_lambda_least_privilege" {
  #checkov:skip=CKV_AWS_355:AWS X-Ray tracing actions require wildcard resource per AWS IAM specification
  name = "${var.name_prefix}-threat-intel-least-privilege"
  role = aws_iam_role.ti_lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ManageOnlyThreatIntelRuleGroup"
        Effect = "Allow"
        Action = [
          "network-firewall:DescribeRuleGroup",
          "network-firewall:UpdateRuleGroup"
        ]
        Resource = [var.threat_intel_rule_group_arn]
      },
      {
        Sid    = "ReadWriteArtifactSnapshots"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.threat_intel_artifacts.arn,
          "${aws_s3_bucket.threat_intel_artifacts.arn}/*"
        ]
      },
      {
        Sid      = "PublishCircuitBreakerAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = [var.security_alerts_topic_arn]
      },
      {
        Sid      = "SendToDLQ"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = [aws_sqs_queue.dlq.arn]
      },
      {
        Sid      = "UseAuditCMK"
        Effect   = "Allow"
        Action   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
        Resource = [var.kms_key_arn]
      },
      {
        Sid    = "CloudWatchLogsWrite"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = [
          "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.name_prefix}-threat-intel-sync:*"
        ]
      },
      {
        Sid      = "XRayTracingWrite"
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_lambda_function" "threat_intel_sync" {
  #checkov:skip=CKV_AWS_117:Lambda pulls public HTTPS threat feeds and calls AWS APIs; runs outside spoke VPCs by design
  #checkov:skip=CKV_AWS_272:Deployment bundle integrity is enforced via GitOps SHA-256 verification in CI
  function_name                  = "${var.name_prefix}-threat-intel-sync"
  description                    = "Rust automated Threat-Intel blocklist aggregator with safelist & circuit breaker"
  role                           = aws_iam_role.ti_lambda.arn
  runtime                        = "provided.al2023"
  handler                        = "bootstrap"
  architectures                  = ["x86_64"]
  filename                       = var.lambda_zip_path
  timeout                        = 60
  memory_size                    = 256
  reserved_concurrent_executions = 1
  kms_key_arn                    = var.kms_key_arn

  tracing_config {
    mode = "Active"
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  environment {
    variables = {
      ENVIRONMENT               = var.environment
      ARTIFACT_BUCKET           = aws_s3_bucket.threat_intel_artifacts.bucket
      ANFW_RULE_GROUP_ARN       = var.threat_intel_rule_group_arn
      SECURITY_ALERTS_TOPIC_ARN = var.security_alerts_topic_arn
    }
  }

  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "ti_schedule" {
  name                = "${var.name_prefix}-ti-sync-schedule"
  description         = "Triggers Rust Threat-Intel blocklist sync on regulated cadence"
  schedule_expression = var.sync_schedule_expression
  tags                = var.tags
}

resource "aws_cloudwatch_event_target" "ti_lambda" {
  rule      = aws_cloudwatch_event_rule.ti_schedule.name
  target_id = "threat-intel-rust-lambda"
  arn       = aws_lambda_function.threat_intel_sync.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.threat_intel_sync.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.ti_schedule.arn
}

resource "aws_cloudwatch_metric_alarm" "ti_sync_errors" {
  alarm_name          = "${var.name_prefix}-threat-intel-sync-errors"
  alarm_description   = "Triggers if Threat-Intel sync fails or trips the circuit breaker"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  dimensions = {
    FunctionName = aws_lambda_function.threat_intel_sync.function_name
  }
  alarm_actions = [var.security_alerts_topic_arn]
  tags          = var.tags
}
