output "cloudtrail_name" {
  description = "Name of the configured CloudTrail trail"
  value       = aws_cloudtrail.security_events.name
}

output "alert_topic_arn" {
  description = "SNS topic ARN; confirm the email subscription"
  value       = aws_sns_topic.security_alerts.arn
}

output "lambda_function_name" {
  description = "Security detector Lambda function name"
  value       = aws_lambda_function.security_detector.function_name
}

output "cloudtrail_bucket_name" {
  description = "Encrypted S3 bucket storing CloudTrail logs"
  value       = aws_s3_bucket.cloudtrail.id
}
