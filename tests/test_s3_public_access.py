import json
import os
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import REGION, config_event, evaluation, invoke, load_handler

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
    entry = invoke(h, config_event("AWS::S3::Bucket", BUCKET))
    assert entry["outcome"] == "would_remediate"
    assert not any(block(s3).values())
    assert alerts()[0]["outcome"] == "would_remediate"


def test_enforce_mode_blocks_public_access(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    entry = invoke(h, config_event("AWS::S3::Bucket", BUCKET))
    assert entry["outcome"] == "remediated"
    assert all(block(s3).values())
    assert alerts()[0]["resource"] == BUCKET


def test_second_run_is_a_no_op(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    invoke(h, config_event("AWS::S3::Bucket", BUCKET))
    alerts()
    assert invoke(h, config_event("AWS::S3::Bucket", BUCKET))["outcome"] == "already_compliant"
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
    entry = invoke(h, config_event("AWS::S3::Bucket", BUCKET))
    assert entry["outcome"] == "skipped_exempt"
    assert not any(block(s3).values())
    assert alerts()[0]["reason"] == "public website, ticket SEC-12"


def test_exempt_tag_without_reason_is_ignored(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "guardrails:exempt", "Value": "true"}]})
    assert invoke(h, config_event("AWS::S3::Bucket", BUCKET))["outcome"] == "remediated"


def test_wrong_event_is_rejected(s3):
    with pytest.raises(ValueError):
        h.lambda_handler(config_event("AWS::EC2::SecurityGroup", "sg-1"), None)


def test_replay_scenario(s3, alerts, monkeypatch):
    """Replay a synthetic event for each S3 rule with different current state."""
    event = config_event("AWS::S3::Bucket", BUCKET)
    other = config_event("AWS::S3::Bucket", BUCKET)
    other["id"] = "example-block-event"
    other["detail"]["configRuleName"] = "s3-bucket-level-public-access-prohibited"
    dry_run = invoke(h, event)
    assert not any(block(s3).values())

    monkeypatch.setenv("DRY_RUN", "false")
    stale = invoke(h, event, pages=[[evaluation(other)], [evaluation(event, "COMPLIANT")]])
    assert not any(block(s3).values())
    assert alerts() == [dry_run]

    repaired = invoke(h, other)
    duplicate = invoke(h, other)
    assert repaired["after"] == block(s3) == h.FULL_BLOCK
    assert alerts() == [repaired]
    records = [dry_run, stale, repaired, duplicate]
    assert [r["outcome"] for r in records] == [
        "would_remediate", "skipped_stale", "remediated", "already_compliant"
    ]
    assert [r["event_id"] for r in records] == [event["id"], event["id"], other["id"], other["id"]]
    assert all(r["config_recorded_at"] for r in records)
    assert stale["config_status"] == "COMPLIANT"
    assert repaired["config_rule"] == other["detail"]["configRuleName"]
    if path := os.getenv("SIMULATION_EVIDENCE"):
        Path(path).write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))


@pytest.mark.parametrize("failure", ["no_result", "wrong_resource", "denied", "insufficient_data"])
def test_unconfirmed_finding_never_changes_bucket(s3, alerts, monkeypatch, caplog, failure):
    monkeypatch.setenv("DRY_RUN", "false")
    event = config_event("AWS::S3::Bucket", BUCKET)
    other = config_event("AWS::S3::Bucket", "another-bucket")
    options = {
        "no_result": {"pages": [[]]},
        "wrong_resource": {"pages": [[evaluation(other)]]},
        "denied": {"error": "AccessDeniedException"},
        "insufficient_data": {"pages": [[evaluation(event, "INSUFFICIENT_DATA")]]},
    }
    with pytest.raises(ClientError if failure == "denied" else RuntimeError):
        invoke(h, event, **options[failure])
    assert "evaluation_unavailable" in caplog.text
    assert not any(block(s3).values())
    assert alerts() == []


def test_deleted_bucket_is_terminal(s3, alerts, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "false")
    s3.delete_bucket(Bucket=BUCKET)
    entry = invoke(h, config_event("AWS::S3::Bucket", BUCKET))
    assert entry["outcome"] == "resource_deleted"
    assert alerts() == []


def test_unverified_s3_write_never_reports_success(s3, alerts, monkeypatch, caplog):
    monkeypatch.setenv("DRY_RUN", "false")
    monkeypatch.setattr(s3, "put_public_access_block", lambda **kwargs: {})
    with pytest.raises(RuntimeError, match="not confirmed"):
        h.remediate(BUCKET, s3=s3)
    assert "verification_failed" in caplog.text
    assert alerts() == []


@pytest.mark.parametrize("field", ["source", "detail-type", "configRuleName"])
def test_wrong_origin_or_rule_rejected(s3, field):
    event = config_event("AWS::S3::Bucket", BUCKET)
    target = event["detail"] if field == "configRuleName" else event
    target[field] = "unexpected"
    with pytest.raises(ValueError):
        h.lambda_handler(event, None)
