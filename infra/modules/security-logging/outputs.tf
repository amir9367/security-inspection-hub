output "kms_key_arn" {
  value = aws_kms_key.audit.arn
}

output "kms_key_id" {
  value = aws_kms_key.audit.key_id
}

output "audit_bucket_name" {
  value = aws_s3_bucket.audit_logs.bucket
}

output "audit_bucket_arn" {
  value = aws_s3_bucket.audit_logs.arn
}

output "alert_log_group_name" {
  value = aws_cloudwatch_log_group.firewall_alert.name
}

output "flow_log_group_name" {
  value = aws_cloudwatch_log_group.firewall_flow.name
}

output "tls_log_group_name" {
  value = aws_cloudwatch_log_group.firewall_tls.name
}

output "security_alerts_topic_arn" {
  value = aws_sns_topic.security_alerts.arn
}
