output "artifact_bucket_name" {
  value = aws_s3_bucket.threat_intel_artifacts.bucket
}

output "artifact_bucket_arn" {
  value = aws_s3_bucket.threat_intel_artifacts.arn
}

output "lambda_function_arn" {
  value = aws_lambda_function.threat_intel_sync.arn
}
