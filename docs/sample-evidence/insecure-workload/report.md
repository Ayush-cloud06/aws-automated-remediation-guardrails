# Policy report: plan.json

- Input type: terraform-plan
- Decision: **fail**
- Active findings: HIGH 6, MEDIUM 1, LOW 3

| Severity | Rule | Resource | ISO 27001:2022 | Message |
|---|---|---|---|---|
| HIGH | `EC2_IMDSV2_NOT_REQUIRED` | `aws_instance.app` | A.8.9, A.5.17 | aws_instance.app does not require IMDSv2 (metadata_options.http_tokens must be "required") |
| HIGH | `EC2_ROOT_VOLUME_UNENCRYPTED` | `aws_instance.app` | A.8.24 | aws_instance.app root volume is not encrypted and the plan sets no EBS default encryption |
| HIGH | `EC2_SG_ADMIN_PORT_PUBLIC` | `aws_security_group.ssh` | A.8.20, A.8.21 | Security group rule aws_security_group.ssh opens admin port 22 to the internet |
| HIGH | `IAM_POLICY_FULL_ADMIN` | `aws_iam_policy.admin` | A.8.2, A.5.15 | aws_iam_policy.admin allows every action on every resource ("*" on "*") |
| HIGH | `S3_PUBLIC_ACCESS_BLOCK_MISSING` | `aws_s3_bucket.uploads` | A.8.3, A.8.12 | aws_s3_bucket.uploads has no public access block with all four settings enabled (bucket or account level) |
| HIGH | `S3_PUBLIC_ACL` | `aws_s3_bucket_acl.uploads` | A.8.3, A.8.12 | aws_s3_bucket_acl.uploads grants a public canned ACL (public-read) |
| MEDIUM | `S3_SSE_NOT_DECLARED` | `aws_s3_bucket.uploads` | A.8.24 | aws_s3_bucket.uploads has no server-side encryption configuration in code |
| LOW | `EC2_REQUIRED_TAGS_MISSING` | `aws_instance.app` | A.5.9 | aws_instance.app is missing required tags: ["CostCenter", "Environment", "Owner"] |
| LOW | `S3_ACCESS_LOGGING_MISSING` | `aws_s3_bucket.uploads` | A.8.15 | aws_s3_bucket.uploads has no server access logging |
| LOW | `S3_VERSIONING_DISABLED` | `aws_s3_bucket.uploads` | A.8.13 | aws_s3_bucket.uploads does not enable versioning |

