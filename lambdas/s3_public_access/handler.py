"""Corrective control: turn on all four S3 public access block settings.

Trigger: AWS Config rule s3-bucket-public-read-prohibited reports NON_COMPLIANT.
"""
from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

import guardrail

CONTROL = "S3_PUBLIC_ACCESS"
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def bucket_tags(s3, bucket: str) -> dict[str, str]:
    try:
        return guardrail.tags_to_dict(s3.get_bucket_tagging(Bucket=bucket)["TagSet"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchTagSet":
            return {}
        raise


def current_block(s3, bucket: str) -> dict[str, bool]:
    try:
        return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return {}
        raise


def remediate(bucket: str, s3=None, sns=None) -> dict:
    s3 = s3 or boto3.client("s3")
    sns = sns or boto3.client("sns")

    reason = guardrail.exemption(bucket_tags(s3, bucket))
    if reason:
        entry = guardrail.record(CONTROL, bucket, "skipped_exempt", reason=reason)
        guardrail.notify(sns, f"Guardrail skipped (exempt): public S3 bucket {bucket}", entry)
        return entry

    before = current_block(s3, bucket)
    if all(before.get(k) for k in FULL_BLOCK):
        return guardrail.record(CONTROL, bucket, "already_compliant")

    if guardrail.dry_run():
        entry = guardrail.record(CONTROL, bucket, "would_remediate", before=before, after=FULL_BLOCK)
    else:
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=FULL_BLOCK)
        entry = guardrail.record(CONTROL, bucket, "remediated", before=before, after=FULL_BLOCK)
    guardrail.notify(sns, f"Guardrail {entry['outcome']}: public S3 bucket {bucket}", entry)
    return entry


def lambda_handler(event, context):
    bucket = guardrail.config_resource(event, "AWS::S3::Bucket")
    return remediate(bucket)
