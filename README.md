# AWS Automated Remediation Guardrails

[![Guardrails CI](https://github.com/Ayush-cloud06/aws-automated-remediation-guardrails/actions/workflows/guardrails.yml/badge.svg?branch=main)](https://github.com/Ayush-cloud06/aws-automated-remediation-guardrails/actions/workflows/guardrails.yml)

Preventive, detective and corrective guardrails for one AWS account, built as one Terraform stack:

- **Prevent:** every Terraform plan goes through a policy gate in CI before it can merge. The gate is the [Cloud Policy Engine](https://github.com/Ayush-cloud06/Cloud-Policy-Engine), pinned to a commit.
- **Detect:** AWS Config rules, GuardDuty and Security Hub.
- **Correct:** EventBridge calls Lambda functions that close a public bucket or revoke internet SSH, and alert when someone creates a root access key.

Each guardrail is mapped to ISO/IEC 27001:2022 Annex A in [docs/control-mapping.md](docs/control-mapping.md).

**Scope: plan-only by design.** Nothing here is deployed to a real AWS account. The stack is planned offline with mock credentials and AWS's documentation account ID (`123456789012`, a validated variable), and the Lambda logic runs against moto, an AWS emulator. A pass means "this design meets the mapped controls", not "an account is protected".

## 1. What it shows

| | |
|---|---|
| Terraform | one root module, 50 planned resources, 4 local modules, plans cleanly offline |
| Remediation functions | 3, packaged from source by Terraform, each with its own least-privilege role |
| Python tests | 48 (Config API stubs, remediation against moto, shared helpers, CI pins and checkout safety) |
| Checkov | 0 failed checks on the stack; 26 skips, each with a written reason next to the resource |
| Plan gate | the stack itself must **pass**; a deliberately insecure workload must **fail** with 10 named findings |

## 2. How it works

```mermaid
flowchart LR
    subgraph CI["CI on every push and pull request"]
        T["pytest<br/>ruff"] --> G
        V["terraform fmt, validate<br/>Checkov"] --> G
        G["plan gate<br/>Cloud Policy Engine @ pinned commit"] --> S["stack: must pass"]
        G --> I["insecure workload:<br/>must fail"]
    end
    subgraph AWS["runtime design (plan-only, never deployed)"]
        C["AWS Config rules"] -->|NON_COMPLIANT| EB["EventBridge"]
        CT["CloudTrail<br/>root CreateAccessKey"] --> EB2["EventBridge<br/>us-east-1"]
        EB --> L1["s3_public_access"]
        EB --> L2["sg_open_ssh"]
        EB2 --> L3["root_access_key"]
        L1 --> SNS["SNS (KMS)"]
        L2 --> SNS
        L3 --> SNS
        GD["GuardDuty"] --> SH["Security Hub"]
        C --> SH
    end
```

**Remediation design.** The functions are built to be safe to switch on:

- **Dry run first.** `dry_run = true` is the default. Functions log and alert what they would change. Anything other than an explicit `"false"` in `DRY_RUN` counts as dry run.
- **Reviewed exemptions.** A resource tagged `guardrails:exempt = true` *and* `guardrails:exempt-reason = <why>` is skipped. An exempt tag without a reason is ignored. Skips are alerted too, so they stay visible.
- **Narrow changes.** `sg_open_ssh` revokes only the public CIDRs of rules that reach port 22 and leaves everything else. A wide rule such as 0-65535 from 0.0.0.0/0 is revoked as a whole, because AWS cannot cut one port out of a range; the alert counts such rules.
- **Recheck before acting.** For S3 and SSH, the handler queries Config for the same resource and rule. It skips a resolved finding and fails without writing if the evaluation is unavailable. It also checks the resource itself, so serial replays after repair do no further work.
- **Verify after writing.** The handler reads the bucket block or security group again before reporting success. An unconfirmed repair records `verification_failed` and raises an error.
- **Evidence.** The decision log links each Config event ID to its rule, current evaluation, resource, outcome and mode. [Replay the four-step simulation](docs/remediation-replay.md) or inspect [sample JSONL](docs/sample-evidence/s3-replay.jsonl).
- **Honest about root keys.** Root access keys can only be deleted while signed in as root, so no Lambda can remove them. That function alerts with the key suffix and source IP, and the Config rule `iam-root-access-key-check` stays non-compliant until a person acts.

## 3. Capability status

- **Implemented** = runs in CI, and a test or run shows it doing the real thing.
- **Simulated** = runs, but against placeholders on purpose (mock credentials, placeholder account ID, moto), and says so.
- **Planned** = designed or written down only.

| Capability | Status | Evidence |
|---|---|---|
| Plan gate with pinned policy engine and reviewed exceptions | ✅ Implemented | `scripts/gate.sh`, `policy-gate/` |
| Insecure workload blocked with named findings | ✅ Implemented | `scripts/regression.sh`, `examples/insecure-workload/` |
| Checkov on the stack, skips with reasons | ✅ Implemented | CI `terraform` job, `test_every_checkov_skip_has_a_reason` |
| Remediation logic (S3 public access, SSH, root key alert) | 🎭 Simulated: code runs in CI against moto, never in a real account | `lambdas/`, `tests/` |
| Pinned tools and actions | ✅ Implemented | `toolchain.versions`, `tests/test_toolchain.py` |
| Terraform stack (Config, GuardDuty, Security Hub, EventBridge, Lambda, SNS with KMS) | 🎭 Simulated: validates, plans and is scanned with mock credentials and a placeholder account ID; never applied, by design | `terraform/`, `terraform/ci.tfvars` |
| Multi-account rollout through AWS Organizations | 📐 Planned; belongs to the landing zone | — |

**Not claimed:** a deployed or operating system, SIEM integration, organization-wide enforcement, CIS or SOC 2 mappings.

## 4. Run it locally

Needs Python 3.12, Terraform 1.17.3, OPA 1.23.3, `jq` and `git`.

```bash
pip install -r requirements-dev.txt
pytest -q

cp terraform/override.tf.example terraform/ci_override.tf   # mock credentials, plan only
bash scripts/gate.sh terraform output/stack                  # expect exit 0 (pass)
bash scripts/regression.sh                                   # expect "OK: insecure workload blocked"
```

The gate creates `.policy-engine` if absent. An existing checkout must be clean and match the pinned commit. If the pin changes, use a new path such as `ENGINE_DIR="$PWD/.policy-engine-next"`. The script stops without replacing old checkouts.

`gate.sh` exits `0` pass, `1` fail, `2` warn, `3` tool or input error.

## 5. If you deploy it into your own account

This repository never applies the stack. The steps below are what a real rollout would look like.


1. Prerequisites: a CloudTrail trail that logs management events (the root key rule depends on it), and no existing AWS Config recorder in the region (an account can have only one).
2. Remove `ci_override.tf` if present, set `account_id` and optionally `alert_email`, then `terraform apply`. Functions start in dry run.
3. Watch the alerts for a while. Tag anything that must stay as it is with an exemption and a reason.
4. Set `dry_run = false` and apply again.

## 6. Known limitations

- Single account and single home region. Config rules and the S3/SSH functions run in `var.region`; the root key rule runs in us-east-1.
- Config can lag actual changes. The S3 handler checks the bucket block but relies on Config to evaluate policy and ACL exposure. A newer change can race any read. Concurrent deliveries can produce duplicate alerts.
- Remediation is triggered by Config, which evaluates on change and can take a few minutes. It is a safety net behind the plan gate, not a replacement for it.
- Lambda functions run outside a VPC, without a dead-letter queue and without code signing. The reasons are recorded next to the resources.
- moto emulates AWS APIs; it is not proof the functions behave identically in a real account.

## 7. Repository map

| Path | What it is |
|---|---|
| [`terraform/`](terraform/) | The stack: root module plus `alerts`, `config`, `detection` and `remediation` modules |
| [`lambdas/`](lambdas/) | Function code; `common/guardrail.py` holds dry run, exemptions, evidence and alerting |
| [`tests/`](tests/) | pytest suites for every function and for CI pins |
| [`policy-gate/`](policy-gate/) | Policy engine pin and this repo's reviewed exceptions |
| [`examples/insecure-workload/`](examples/insecure-workload/) | Terraform the gate must refuse, and the findings it must name |
| [`scripts/`](scripts/) | `gate.sh` and `regression.sh` |
| [`docs/sample-evidence/`](docs/sample-evidence/) | Gate reports from one run: the stack passing and the insecure workload failing |
| [`docs/control-mapping.md`](docs/control-mapping.md) | Guardrails mapped to ISO/IEC 27001:2022 Annex A |

## History

The first version (January 2026) kept each part in its own folder, so Terraform treated every folder as a separate root and the cross-references between them could not resolve. The OPA step used `--fail` with a `count(...) > 0` query, which never fails, so the gate passed everything. The root key function tried to delete root keys, which IAM does not allow from a role, and the Config rule for SSH used an identifier that does not exist. This version keeps the same three remediations and the same prevent, detect, correct idea, and fixes those problems.

## About

Built by [Ayush Kumar Yadav](https://github.com/Ayush-cloud06) ([ayushcloud.dev](https://www.ayushcloud.dev/)). I design the controls, write the requirements and tests, and review every change; AI coding agents help with the implementation. More in [How I build](https://github.com/Ayush-cloud06#how-i-build).

Related: [Cloud Policy Engine](https://github.com/Ayush-cloud06/Cloud-Policy-Engine) (before deploy) · [Cloud Security & Compliance Automation](https://github.com/Ayush-cloud06/cloud-security-compliance-automation) (at runtime) · [Ayka compliance gate](https://github.com/Ayush-cloud06/Ayka-Secure-Technologies-GmbH) · [Cloud Platform Control Plane](https://github.com/Ayush-cloud06/cloud-platform-control-plane)

## License

[Apache 2.0](LICENSE)
