import boto3
import pytest

from conftest import REGION, config_event, load_handler

h = load_handler("s3_public_access")
BUCKET = "guardrails-test-bucket"


@pytest.fixture
def s3(aws):
    client = boto3.client("s3", region_name=REGION)
    client.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    open_block = dict.fromkeys(keys, False)
    client.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration=open_block)
    return client


def block(s3):
    return s3.get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]


def test_dry_run_changes_nothing_but_alerts(s3, alerts):
    entry = h.lambda_handler(config_event("AWS::S3::Bucket", BUCKET), None)
    assert entry["outcome"] == "would_remediate"
    assert not any(block(s3).values())
    assert alerts()[0]["outcome"] == "would_remediate"


def test_enforce_mode_blocks_public_access(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    entry = h.lambda_handler(config_event("AWS::S3::Bucket", BUCKET), None)
    assert entry["outcome"] == "remediated"
    assert all(block(s3).values())
    assert alerts()[0]["resource"] == BUCKET


def test_second_run_is_a_no_op(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    h.lambda_handler(config_event("AWS::S3::Bucket", BUCKET), None)
    alerts()
    assert h.lambda_handler(config_event("AWS::S3::Bucket", BUCKET), None)["outcome"] == "already_compliant"
    assert alerts() == []


def test_bucket_without_any_block_is_remediated(aws, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="bare", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.delete_public_access_block(Bucket="bare")
    assert h.remediate("bare")["outcome"] == "remediated"


def test_exempt_bucket_is_skipped_and_still_reported(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [
        {"Key": "guardrails:exempt", "Value": "true"},
        {"Key": "guardrails:exempt-reason", "Value": "public website, ticket SEC-12"}]})
    entry = h.lambda_handler(config_event("AWS::S3::Bucket", BUCKET), None)
    assert entry["outcome"] == "skipped_exempt"
    assert not any(block(s3).values())
    assert alerts()[0]["reason"] == "public website, ticket SEC-12"


def test_exempt_tag_without_reason_is_ignored(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "guardrails:exempt", "Value": "true"}]})
    assert h.lambda_handler(config_event("AWS::S3::Bucket", BUCKET), None)["outcome"] == "remediated"


def test_wrong_event_is_rejected(s3):
    with pytest.raises(ValueError):
        h.lambda_handler(config_event("AWS::EC2::SecurityGroup", "sg-1"), None)
