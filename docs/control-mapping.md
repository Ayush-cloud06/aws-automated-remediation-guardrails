# Control mapping

Every guardrail in this repository, the AWS mechanism behind it, the ISO/IEC 27001:2022 Annex A controls it supports, and how far it is built. Status words follow the README: **Implemented** runs in CI and a test shows it working; **Simulated** runs against placeholders on purpose (mock credentials, AWS's documentation account ID `123456789012`, the moto emulator). The repository is plan-only by design; nothing is deployed to a real account.

## Preventive: before anything reaches AWS

| Guardrail | Mechanism | ISO 27001:2022 | Status |
|---|---|---|---|
| Plan gate: public S3, admin ports open to the internet, IMDSv1, unencrypted volumes, wildcard IAM, users and access keys, missing flow logs | Cloud Policy Engine (OPA/Rego) at a pinned commit, run on the Terraform plan in CI; fail, warn and pass decided by control severity | A.8.9, A.8.32 | Implemented: the insecure workload is blocked in CI with 10 named findings |
| Source scan of this stack | Checkov on `terraform/`; every skip carries a reason in the code and a test enforces that | A.8.9, A.8.25 | Implemented |
| Reviewed exceptions | `policy-gate/exceptions/exceptions.yaml` with reason, owner and expiry | A.5.36, A.8.32 | Implemented |

## Detective: runtime design

| Guardrail | Mechanism | ISO 27001:2022 | Status |
|---|---|---|---|
| Public S3 bucket | Config rules `s3-bucket-public-read-prohibited`, `s3-bucket-level-public-access-prohibited` | A.8.3, A.8.12, A.8.16 | Simulated (planned and scanned, not deployed) |
| SSH open to the internet | Config rule `restricted-ssh` (`INCOMING_SSH_DISABLED`) | A.8.20, A.8.16 | Simulated (planned and scanned, not deployed) |
| Root account hygiene | Config rules `root-account-mfa-enabled`, `iam-root-access-key-check` | A.8.2, A.8.5 | Simulated (planned and scanned, not deployed) |
| Threat detection | GuardDuty detector, findings every 15 minutes | A.8.16, A.5.7 | Simulated (planned and scanned, not deployed) |
| Posture | Security Hub with AWS Foundational Security Best Practices | A.8.16, A.5.36 | Simulated (planned and scanned, not deployed) |

## Corrective: automatic response

| Guardrail | Trigger | Action | ISO 27001:2022 | Status |
|---|---|---|---|---|
| `s3_public_access` | Either S3 Config rule turns NON_COMPLIANT | Turns on all four public access block settings | A.8.3, A.8.12 | Simulated with Config stubs and moto in [S3 tests](../tests/test_s3_public_access.py) |
| `sg_open_ssh` | `restricted-ssh` turns NON_COMPLIANT | Revokes only the public CIDRs of rules that reach port 22 | A.8.20 | Simulated with Config stubs and moto in [SSH tests](../tests/test_sg_open_ssh.py) |
| `root_access_key` | CloudTrail `CreateAccessKey` by root (EventBridge in us-east-1) | Urgent alert with key suffix and source IP; deletion is a manual root action | A.5.17, A.6.8 | Simulated: code and 4 tests |

S3 and SSH run in **dry-run by default** (`dry_run = true`). They log and alert what they would change. Root key creation always alerts. A resource tagged `guardrails:exempt = true` with a `guardrails:exempt-reason` is skipped, and the skip is still alerted.

## Alerting and evidence

| Item | Mechanism | ISO 27001:2022 | Status |
|---|---|---|---|
| Alerts | One SNS topic per region, encrypted with a customer-managed KMS key with rotation | A.6.8, A.8.24 | Simulated (planned and scanned, not deployed) |
| Delayed delivery and repair verification | [Recheck Config and read back state](remediation-replay.md) | A.8.15, A.8.16 | Simulated with API stubs and moto, recorded in the CI artifact `simulated-remediation` |
| Evidence of each decision | One JSON line per decision (control, resource, outcome, before/after, dry-run flag) in the function's log group, 365-day retention | A.8.15 | Simulated: code and tests against moto |
| Evidence of each gate run | `report.json`, `report.md`, `manifest.json` (SHA-256 of plan, policies, metadata, exceptions) as a CI artifact | A.8.15, A.8.32 | Implemented |
