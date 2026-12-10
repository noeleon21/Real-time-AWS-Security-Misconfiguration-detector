variable "aws_region" {
  description = "AWS region in which to deploy the detector"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Name prefix for detector resources"
  type        = string
  default     = "aws-security-misconfiguration-detector"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,64}$", var.project_name))
    error_message = "project_name must contain 3-64 lowercase letters, numbers, and hyphens."
  }
}

variable "alert_email" {
  description = "Email address to subscribe to security alerts"
  type        = string

  validation {
    condition     = can(regex("^[^@]+@[^@]+\\.[^@]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}

variable "bedrock_model_id" {
  description = "Amazon Bedrock foundation model ID"
  type        = string
  default     = "anthropic.claude-3-haiku-20240307-v1:0"
}

variable "tags" {
  description = "Additional resource tags"
  type        = map(string)
  default     = {}
}
