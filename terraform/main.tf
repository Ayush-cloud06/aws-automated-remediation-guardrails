# The guardrails stack in one root module:
#   detective  - AWS Config rules, GuardDuty, Security Hub
#   corrective - EventBridge -> Lambda remediation for public S3 and open SSH
#   alerting   - one KMS-encrypted SNS topic that every function reports to
# Preventive checks run before deployment in CI (see .github/workflows and policy-gate/).

locals {
  name = "guardrails"
  tags = {
    Project     = "aws-automated-remediation-guardrails"
    Owner       = var.owner
    Environment = "security"
    ManagedBy   = "terraform"
  }
  lambda_dir = "${path.root}/../lambdas"
}

module "alerts" {
  source      = "./modules/alerts"
  name        = "${local.name}-security-alerts"
  account_id  = var.account_id
  alert_email = var.alert_email
}

module "alerts_us_east_1" {
  source      = "./modules/alerts"
  providers   = { aws = aws.us_east_1 }
  name        = "${local.name}-security-alerts"
  account_id  = var.account_id
  alert_email = var.alert_email
}

module "config" {
  source     = "./modules/config"
  name       = local.name
  account_id = var.account_id
  region     = var.region
}

module "detection" {
  source = "./modules/detection"
  region = var.region
}

module "s3_public_access" {
  source = "./modules/remediation"

  name        = "${local.name}-s3-public-access"
  description = "Turns on the S3 public access block when Config reports a public bucket"
  source_dir  = "${local.lambda_dir}/s3_public_access"
  common_dir  = "${local.lambda_dir}/common"

  event_pattern = {
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      configRuleName      = [module.config.rule_names.s3_public_read, module.config.rule_names.s3_bucket_public_access]
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  }

  policy_statements = [
    {
      sid       = "RecheckConfigFinding"
      actions   = ["config:GetComplianceDetailsByResource"]
      resources = ["*"] # Config does not support resource-level permissions for this read.
    },
    {
      # Config findings can name buckets not known at deployment time.
      # This grants the listed actions on all matching bucket ARNs; narrow the set when possible.
      sid       = "ReadAndBlockPublicAccess"
      actions   = ["s3:GetBucketTagging", "s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock"]
      resources = ["arn:aws:s3:::*"]
    },
  ]

  sns_topic_arn      = module.alerts.topic_arn
  kms_key_arn        = module.alerts.kms_key_arn
  dry_run            = var.dry_run
  log_retention_days = var.log_retention_days
}

module "sg_open_ssh" {
  source = "./modules/remediation"

  name        = "${local.name}-sg-open-ssh"
  description = "Revokes SSH ingress from the internet when Config reports it"
  source_dir  = "${local.lambda_dir}/sg_open_ssh"
  common_dir  = "${local.lambda_dir}/common"

  event_pattern = {
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      configRuleName      = [module.config.rule_names.restricted_ssh]
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  }

  policy_statements = [
    {
      sid       = "RecheckConfigFinding"
      actions   = ["config:GetComplianceDetailsByResource"]
      resources = ["*"] # Config does not support resource-level permissions for this read.
    },
    {
      sid       = "DescribeGroups"
      actions   = ["ec2:DescribeSecurityGroups"]
      resources = ["*"] # Describe* calls do not support resource-level permissions
    },
    {
      sid       = "RevokeIngress"
      actions   = ["ec2:RevokeSecurityGroupIngress"]
      resources = ["arn:aws:ec2:${var.region}:${var.account_id}:security-group/*"]
    },
  ]

  sns_topic_arn      = module.alerts.topic_arn
  kms_key_arn        = module.alerts.kms_key_arn
  dry_run            = var.dry_run
  log_retention_days = var.log_retention_days
}

module "root_access_key" {
  source    = "./modules/remediation"
  providers = { aws = aws.us_east_1 }

  name        = "${local.name}-root-access-key"
  description = "Alerts when an access key is created for the root user"
  source_dir  = "${local.lambda_dir}/root_access_key"
  common_dir  = "${local.lambda_dir}/common"

  event_pattern = {
    source        = ["aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource  = ["iam.amazonaws.com"]
      eventName    = ["CreateAccessKey"]
      userIdentity = { type = ["Root"] }
    }
  }

  # Alert only: root keys can be deleted only while signed in as root.
  policy_statements = []

  sns_topic_arn      = module.alerts_us_east_1.topic_arn
  kms_key_arn        = module.alerts_us_east_1.kms_key_arn
  dry_run            = var.dry_run
  log_retention_days = var.log_retention_days
}
