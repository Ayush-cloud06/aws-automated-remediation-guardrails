"""Shared behaviour for every remediation function.

- DRY_RUN=true (the default) logs and alerts what would change but changes nothing.
- A resource tagged guardrails:exempt=true with a non-empty guardrails:exempt-reason
  is left alone; the skip is still logged and alerted, so it stays visible.
- Every decision is written as one JSON line, which is the evidence record in
  CloudWatch Logs.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

EXEMPT_TAG = "guardrails:exempt"
EXEMPT_REASON_TAG = "guardrails:exempt-reason"

logger = logging.getLogger("guardrails")
logger.setLevel(logging.INFO)


def dry_run() -> bool:
    """Fail safe: anything other than an explicit "false" means dry run."""
    return os.environ.get("DRY_RUN", "true").strip().lower() != "false"


def tags_to_dict(tags: list[dict[str, str]] | None) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in tags or [] if "Key" in t and "Value" in t}


def exemption(tags: dict[str, str]) -> str | None:
    """Return the exemption reason, or None if the resource is in scope.

    An exempt tag without a reason does not count: an exemption nobody can explain
    is not a reviewed decision.
    """
    if tags.get(EXEMPT_TAG, "").lower() != "true":
        return None
    reason = tags.get(EXEMPT_REASON_TAG, "").strip()
    return reason or None


def record(control: str, resource: str, outcome: str, **details: Any) -> dict[str, Any]:
    entry = {
        "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
        "control": control,
        "resource": resource,
        "outcome": outcome,
        "dry_run": dry_run(),
        **details,
    }
    logger.info(json.dumps(entry, sort_keys=True, default=str))
    return entry


def notify(sns_client: Any, subject: str, entry: dict[str, Any]) -> None:
    """Publish the record to the alert topic, if one is configured."""
    topic = os.environ.get("SNS_TOPIC_ARN")
    if not topic:
        logger.warning("SNS_TOPIC_ARN not set; alert for %s not sent", entry.get("resource"))
        return
    sns_client.publish(TopicArn=topic, Subject=subject[:100], Message=json.dumps(entry, indent=2, default=str))


def config_resource(event: dict[str, Any], expected_type: str) -> str:
    """Resource ID from an AWS Config "Compliance Change" event, checked for type and status."""
    detail = event.get("detail") or {}
    if detail.get("resourceType") != expected_type:
        raise ValueError(f"expected {expected_type}, got {detail.get('resourceType')!r}")
    status = (detail.get("newEvaluationResult") or {}).get("complianceType")
    if status != "NON_COMPLIANT":
        raise ValueError(f"event is not a NON_COMPLIANT evaluation (got {status!r})")
    resource_id = detail.get("resourceId")
    if not resource_id:
        raise ValueError("event has no resourceId")
    return resource_id


def current_evaluation(config, resource_type: str, resource_id: str, rule: str) -> dict:
    """Only the named rule for this resource can authorize a repair."""
    pages = config.get_paginator("get_compliance_details_by_resource").paginate(
        ResourceType=resource_type, ResourceId=resource_id,
    )
    for page in pages:
        for result in page.get("EvaluationResults", []):
            key = result["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            if (key["ConfigRuleName"], key["ResourceType"], key["ResourceId"]) == (rule, resource_type, resource_id):
                return result
    return {}


def handle_finding(event, control, resource_type, allowed_rules, remediate, config=None):
    """Recheck Config before touching the resource. An inconclusive read must be retried."""
    resource = config_resource(event, resource_type)
    rule = event["detail"].get("configRuleName")
    if event.get("source") != "aws.config" or event.get("detail-type") != "Config Rules Compliance Change":
        raise ValueError("expected a Config Rules Compliance Change")
    if rule not in allowed_rules:
        raise ValueError(f"unexpected Config rule: {rule!r}")

    evidence = {"event_id": event.get("id"), "config_rule": rule}
    try:
        result = current_evaluation(config or boto3.client("config"), resource_type, resource, rule)
    except (ClientError, BotoCoreError) as exc:
        record(control, resource, "evaluation_unavailable", error=type(exc).__name__, **evidence)
        raise
    status = result.get("ComplianceType")
    evidence["config_status"] = status
    if result.get("ResultRecordedTime"):
        evidence["config_recorded_at"] = result["ResultRecordedTime"].isoformat()
    if status == "COMPLIANT":
        return record(control, resource, "skipped_stale", **evidence)
    if status != "NON_COMPLIANT":
        record(control, resource, "evaluation_unavailable", **evidence)
        raise RuntimeError(f"No conclusive Config evaluation for {rule} on {resource}")

    try:
        return remediate(resource, **evidence)
    except ClientError as exc:
        error = exc.response["Error"]["Code"]
        if error in ("NoSuchBucket", "InvalidGroup.NotFound"):
            return record(control, resource, "resource_deleted", error=error, **evidence)
        record(control, resource, "request_failed", error=error, operation=exc.operation_name, **evidence)
        raise
