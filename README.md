# Real-time AWS Security Misconfiguration Detector

Terraform deploys a near-real-time AWS security change detector for IAM, S3, and EC2 security-group configuration. A CloudTrail event is routed by EventBridge to Lambda, which identifies the resource and actor, asks Amazon Bedrock to assess risk, proposes a review-only AWS CLI rollback, and publishes an encrypted SNS email alert.

## Architecture

```mermaid
flowchart LR
  AWS[AWS Configuration API] --> CT[CloudTrail]
  CT --> EB[EventBridge]
  EB --> L[Lambda Python]
  L --> BR[Amazon Bedrock]
  L --> SNS[Encrypted SNS topic]
  SNS --> EM[Confirmed email subscriber]
```

- **CloudTrail:** a multi-region management-events trail with log-file validation and an encrypted, versioned, private S3 destination.
- **EventBridge:** filters relevant IAM, S3, and security-group API calls before invoking Lambda.
- **Lambda:** 25-second timeout; it uses the account's unreserved Lambda concurrency so deployment works with the default account quota. The handler extracts CloudTrail fields, calls Bedrock, falls back safely if AI is unavailable, and publishes an alert. If you need a per-function concurrency cap, first request enough account concurrency to leave AWS's required minimum of 10 unreserved executions.
- **Bedrock:** returns a risk level, explanation, and rollback suggestion. Model access must be enabled in the selected region before deployment.
- **SNS:** KMS-encrypted topic with email subscription. The email address must be confirmed.

## Prerequisites

- AWS account and credentials with permissions to create the resources in this project.
- Terraform 1.5 or newer.
- AWS CLI configured for the target account and region.
- Amazon Bedrock model access enabled for `bedrock_model_id` in the target region.
- Python 3.12 and boto3 are available in the Lambda runtime; pytest is only needed for local tests.

## Deploy

1. Copy the example variables:

   ```bash
   cp terraform.tfvars.example terraform.tfvars
   ```

2. Set `alert_email` and, if needed, `aws_region` and `bedrock_model_id`.

3. Initialize and review:

   ```bash
   terraform init
   terraform fmt -check -recursive
   terraform validate
   terraform plan
   ```

4. Deploy:

   ```bash
   terraform apply
   ```

5. Open the AWS SNS console and confirm the subscription email. Until confirmed, delivery is disabled.

## Validate

Run local unit tests:

```bash
python -m pytest tests
```

Generate a safe test event by changing a non-production security group, such as adding a temporary description or rule approved for testing. CloudTrail delivery to EventBridge commonly arrives in under 30 seconds, though CloudTrail service latency can vary. SNS and Bedrock latency are not guaranteed; CloudTrail delivery is the controlling dependency.

## Security and Operations

- The Lambda IAM role can only invoke the configured Bedrock model, publish to this topic, write its own logs, and use the alert KMS key.
- SNS, S3, CloudTrail log-file validation, and S3 versioning are enabled.
- Rollback commands are suggestions only. Lambda does not execute rollback operations.
- Review the identity, region, resource, and exact request parameters before running any command.
- Keep this repository free of secrets and real email addresses.
- Use a Terraform backend with encryption and locking for team use.
- Bedrock and SNS are regional services; deploy in a region with model availability and configure quotas as needed.

## Destroy

```bash
terraform destroy
```

The CloudTrail S3 bucket is protected with `force_destroy = false`; remove all logs manually before destroying only if the bucket contents are no longer required. Audit and data-retention requirements may prohibit deletion.
