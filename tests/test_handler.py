import importlib.util
import os
from pathlib import Path


os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")

handler_path = Path(__file__).parents[1] / "lambda" / "handler.py"
spec = importlib.util.spec_from_file_location("handler", handler_path)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)


def test_security_group_ingress_rollback():
    detail = {
        "eventName": "AuthorizeSecurityGroupIngress",
        "eventSource": "ec2.amazonaws.com",
        "requestParameters": {"groupId": "sg-12345678"},
    }
    assert "revoke-security-group-ingress" in handler.rollback_template(detail)


def test_s3_public_access_rollback():
    detail = {
        "eventName": "PutBucketPublicAccessBlock",
        "eventSource": "s3.amazonaws.com",
        "requestParameters": {"bucketName": "example-bucket"},
    }
    assert "put-public-access-block" in handler.rollback_template(detail)


def test_resource_extraction():
    detail = {
        "requestParameters": {"bucketName": "example-bucket"},
        "resources": [{"ARN": "arn:aws:s3:::example-bucket"}],
    }
    result = handler.extract_resource(detail)
    assert "example-bucket" in result
