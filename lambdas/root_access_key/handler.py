"""Detective control with an alert: a root user access key was created.

Trigger: EventBridge rule on the CloudTrail event iam:CreateAccessKey with
userIdentity.type = Root. IAM events are delivered in us-east-1 only.

This function does not delete the key. Root access keys can only be managed
while signed in as root, so no Lambda role can remove them. The response is a
high-priority alert with the key ID suffix and the source IP, plus the AWS Config
rule iam-root-access-key-check as the standing detective control.
"""
from __future__ import annotations

import boto3

import guardrail

CONTROL = "IAM_ROOT_ACCESS_KEY"


def lambda_handler(event, context, sns=None):
    detail = event.get("detail") or {}
    identity = detail.get("userIdentity") or {}
    if detail.get("eventName") != "CreateAccessKey" or identity.get("type") != "Root":
        raise ValueError("not a root CreateAccessKey event")

    key_id = ((detail.get("responseElements") or {}).get("accessKey") or {}).get("accessKeyId", "")
    entry = guardrail.record(
        CONTROL,
        f"arn:aws:iam::{identity.get('accountId', 'unknown')}:root",
        "alerted_manual_action_required",
        key_id_suffix=key_id[-4:] if key_id else "unknown",
        source_ip=detail.get("sourceIPAddress"),
        event_time=detail.get("eventTime"),
        required_action="Sign in as root, delete the access key, and review CloudTrail for its use.",
    )
    guardrail.notify(sns or boto3.client("sns"), "URGENT: root access key created", entry)
    return entry
