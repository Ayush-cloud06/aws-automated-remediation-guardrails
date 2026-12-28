# Sample evidence

Output of the plan gate from one local run on 2026-12-28 (Terraform 1.17.3, OPA 1.23.3, mock credentials, no AWS account). CI produces the same files on every run as the `gate-evidence` artifact.

| Input | Decision | Files |
|---|---|---|
| The guardrails stack in [`terraform/`](../../terraform/) | **pass** | [report](stack/report.md) · [JSON](stack/report.json) · [manifest](stack/manifest.json) |
| The deliberately insecure workload in [`examples/insecure-workload/`](../../examples/insecure-workload/) | **fail**, 10 named findings | [report](insecure-workload/report.md) · [JSON](insecure-workload/report.json) · [manifest](insecure-workload/manifest.json) |

The manifest holds SHA-256 hashes of the input, the policies and the outputs. They prove the files belong together, not who made them.

Reproduce it with the commands in section 4 of the [README](../../README.md).
