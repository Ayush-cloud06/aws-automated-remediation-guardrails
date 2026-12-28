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
