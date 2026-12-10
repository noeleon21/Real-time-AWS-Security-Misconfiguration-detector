import json
import os
import re

import boto3
from botocore.config import Config


bedrock = boto3.client(
    "bedrock-runtime",
    config=Config(connect_timeout=3, read_timeout=20, retries={"max_attempts": 2}),
)
sns = boto3.client("sns")


def safe(value, limit=500):
    if value is None:
        return "none"
    text = json.dumps(value, default=str) if not isinstance(value, str) else value
    return text[:limit]


def rollback_template(detail):
    event = detail.get("eventName", "")
    params = detail.get("requestParameters") or {}
    service = detail.get("eventSource", "")

    if event == "AuthorizeSecurityGroupIngress":
        group_id = params.get("groupId") or params.get("groupId", "GROUP_ID")
        return f"aws ec2 revoke-security-group-ingress --group-id {group_id} --ip-permissions '<ingress-permissions-from-cloudtrail>'"
    if event == "AuthorizeSecurityGroupEgress":
        group_id = params.get("groupId") or "GROUP_ID"
        return f"aws ec2 revoke-security-group-egress --group-id {group_id} --ip-permissions '<egress-permissions-from-cloudtrail>'"
    if event in ("PutBucketPolicy", "PutBucketAcl"):
        bucket = params.get("bucketName") or "BUCKET_NAME"
        if event == "PutBucketPolicy":
            return f"aws s3api delete-bucket-policy --bucket {bucket}"
        return f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
    if event in (
        "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock",
        "PutPublicAccessBlock",
        "DeletePublicAccessBlock",
    ):
        bucket = params.get("bucketName") or "BUCKET_NAME"
        return f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
    if event.startswith("Attach"):
        parts = re.findall(r"[^A-Z]+|[A-Z][^A-Z]*", event)
        target_type = next((p.lower() for p in parts if p.lower() in ("role", "user", "group")), None)
        if target_type:
            target = params.get(f"{target_type}Name") or f"{target_type.upper()}_NAME"
            policy_arn = params.get("policyArn") or "POLICY_ARN"
            return f"aws iam detach-{target_type}-policy --{target_type}-name {target} --policy-arn {policy_arn}"
    if event.startswith("Put") and event.endswith("Policy"):
        if "roleName" in params:
            return f"aws iam delete-role-policy --role-name {params['roleName']} --policy-name {params.get('policyName', 'POLICY_NAME')}"
        if "userName" in params:
            return f"aws iam delete-user-policy --user-name {params['userName']} --policy-name {params.get('policyName', 'POLICY_NAME')}"
        if "groupName" in params:
            return f"aws iam delete-group-policy --group-name {params['groupName']} --policy-name {params.get('policyName', 'POLICY_NAME')}"
    if event == "CreatePolicy":
        policy_arn = params.get("arn") or "POLICY_ARN_FROM_CREATION_RESPONSE"
        return f"aws iam delete-policy --policy-arn {policy_arn}"

    return f"# {service or 'AWS'} {event}: verify CloudTrail requestParameters and perform a reviewed rollback"


def extract_resource(detail):
    params = detail.get("requestParameters") or {}
    resources = detail.get("resources") or []
    candidates = [
        params.get("groupId"),
        params.get("bucketName"),
        params.get("roleName"),
        params.get("userName"),
        params.get("policyArn"),
        params.get("policyName"),
        params.get("arn"),
    ]
    candidates.extend(r.get("ARN") or r.get("identifier") for r in resources if isinstance(r, dict))
    return ", ".join(str(x) for x in candidates if x) or "Not identified"


def bedrock_prompt(detail):
    return {
        "role": "You are an AWS security analyst. Return strict JSON only.",
        "task": (
            "Assess whether this CloudTrail change is likely risky. Consider public network ingress, "
            "public S3 access, policy broadening, and IAM privilege escalation."
        ),
        "event": {
            "eventName": detail.get("eventName"),
            "eventSource": detail.get("eventSource"),
            "awsRegion": detail.get("awsRegion"),
            "userIdentity": safe(detail.get("userIdentity"), 1500),
            "requestParameters": safe(detail.get("requestParameters"), 2500),
            "responseElements": safe(detail.get("responseElements"), 1500),
        },
        "required_output": {
            "risk_level": "HIGH | MEDIUM | LOW",
            "summary": "one concise sentence",
            "reason": "specific security explanation",
            "rollback_cli": "copy-paste-safe AWS CLI command or review instruction",
        },
    }


def call_bedrock(detail, model_id):
    prompt = json.dumps(bedrock_prompt(detail))
    if "anthropic" in model_id:
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 700,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}],
        }
    else:
        body = {
            "messages": [{"role": "user", "content": [{"text": prompt}]}],
            "inferenceConfig": {"maxTokens": 700, "temperature": 0},
        }

    response = bedrock.invoke_model(
        modelId=model_id,
        contentType="application/json",
        accept="application/json",
        body=json.dumps(body).encode("utf-8"),
    )
    payload = json.loads(response["body"].read())

    if "anthropic" in model_id:
        text = "".join(part.get("text", "") for part in payload.get("content", []))
    else:
        text = "".join(
            block.get("text", "")
            for block in payload.get("output", {}).get("message", {}).get("content", [])
        )

    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError("Bedrock response did not contain a JSON object")
    return json.loads(match.group(0))


def lambda_handler(event, context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName", "UnknownEvent")
    resource = extract_resource(detail)
    rollback = rollback_template(detail)

    try:
        analysis = call_bedrock(detail, os.environ["BEDROCK_MODEL_ID"])
        risk = str(analysis.get("risk_level", "MEDIUM")).upper()
        if risk not in {"HIGH", "MEDIUM", "LOW"}:
            risk = "MEDIUM"
        summary = safe(analysis.get("summary"), 300)
        reason = safe(analysis.get("reason"), 1000)
        bedrock_rollback = safe(analysis.get("rollback_cli"), 1000)
        if not bedrock_rollback or bedrock_rollback == "none":
            bedrock_rollback = rollback
    except Exception as exc:
        risk = "MEDIUM"
        summary = f"AWS change detected: {event_name}"
        reason = f"Bedrock analysis unavailable: {type(exc).__name__}"
        bedrock_rollback = rollback

    alert = (
        f"AWS SECURITY CHANGE DETECTED\n"
        f"Risk: {risk}\n"
        f"Summary: {summary}\n"
        f"Event: {event_name}\n"
        f"Service: {detail.get('eventSource', 'unknown')}\n"
        f"Region: {detail.get('awsRegion', 'unknown')}\n"
        f"Resource: {resource}\n"
        f"Actor ARN: {safe((detail.get('userIdentity') or {}).get('arn'), 300)}\n"
        f"Time: {detail.get('eventTime', 'unknown')}\n"
        f"Source IP: {safe((detail.get('sourceIPAddress')), 100)}\n"
        f"Explanation: {reason}\n"
        f"Rollback CLI (review before running):\n{bedrock_rollback}\n"
        f"CloudTrail console: https://console.aws.amazon.com/cloudtrail/home"
    )

    sns.publish(
        TopicArn=os.environ["SNS_TOPIC_ARN"],
        Subject=f"[{risk}] AWS security change: {event_name}"[:100],
        Message=alert,
    )

    print(json.dumps({"risk": risk, "eventName": event_name, "resource": resource}))
    return {"statusCode": 200, "body": json.dumps({"alertPublished": True})}
