# What happens when a Config finding arrives twice?

The [S3 replay test](../tests/test_s3_public_access.py) exercises two synthetic events on a bucket with all four public access block flags disabled. The test stubs AWS Config responses and runs S3, SNS and SQS in moto. No live account is involved.

Run the full unit job after installing the development requirements. The [sample](sample-evidence/s3-replay.jsonl) uses synthetic IDs. Timestamps vary between runs.

```bash
mkdir -p output
SIMULATION_EVIDENCE=output/s3-replay.jsonl pytest -q --junitxml=output/unit-results.xml
jq -r '[.event_id, .config_status, .outcome] | @tsv' output/s3-replay.jsonl
```

| Event and mode | Current evaluation for this rule | Recorded decision | Observable result |
|---|---|---|---|
| Public read, dry run | Noncompliant | `would_remediate` | The alert describes a proposed block. The bucket stays unchanged. |
| Same event, enforcement | Compliant on the second page | `skipped_stale` | The first page has a failing **different** rule. No write or new alert. |
| Public access block, enforcement | Noncompliant | `remediated` | The read after the write confirms four enabled flags. One repair alert. |
| Same block event, enforcement | Still noncompliant | `already_compliant` | The bucket already has all four flags. No write or new alert. |

The CI artifact `simulated-remediation` contains the four decisions and JUnit test results. The SSH suite also covers a resolved finding, a repair and a replay.

## When to investigate

- `evaluation_unavailable` means the handler could not confirm the rule's verdict. Check the rule, resource ID and access to [GetComplianceDetailsByResource](https://docs.aws.amazon.com/config/latest/APIReference/API_GetComplianceDetailsByResource.html). The invocation fails before a write.
- `resource_deleted` means the service returned a missing bucket or security group error after Config still reported noncompliance. Check the asset history before closing the case.
- `verification_failed` means the handler attempted a write but the next read still showed exposure. Inspect the latest resource state and check for conflicting automation. The invocation fails. A later attempt starts with a fresh Config read.
- `request_failed` includes the service operation and error code. A notification can fail after a completed write. Check the decision log before retrying.

Only the two corrective Lambda roles gain the Config read. The [AWS Config permissions table](https://docs.aws.amazon.com/service-authorization/latest/reference/list_config.html) lists no resource type for this action. The read therefore uses `Resource = "*"`. The root-key function receives no additional permissions.

This design checks the latest available verdict and current resource state. It has no distributed lock or exactly-once delivery guarantee. Config can lag changes and two invocations can overlap. An alert failure after a verified repair can leave only the decision log, since a serial replay skips the fixed resource.
