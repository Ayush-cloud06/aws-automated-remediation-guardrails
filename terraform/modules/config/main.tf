variable "name" {
  description = "Name prefix."
  type        = string
}

variable "account_id" {
  description = "Account ID, used in the delivery bucket policy."
  type        = string
}

variable "region" {
  description = "Region the recorder runs in."
  type        = string
}

locals {
  bucket_name = "${var.name}-config-${var.account_id}-${var.region}"

  # rule name => AWS managed rule identifier
  managed_rules = {
    s3_public_read          = { name = "s3-bucket-public-read-prohibited", id = "S3_BUCKET_PUBLIC_READ_PROHIBITED" }
    s3_bucket_public_access = { name = "s3-bucket-level-public-access-prohibited", id = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED" }
    restricted_ssh          = { name = "restricted-ssh", id = "INCOMING_SSH_DISABLED" }
    root_mfa                = { name = "root-account-mfa-enabled", id = "ROOT_ACCOUNT_MFA_ENABLED" }
    root_access_key         = { name = "iam-root-access-key-check", id = "IAM_ROOT_ACCESS_KEY_CHECK" }
  }
}

# --- delivery bucket ---------------------------------------------------------

resource "aws_s3_bucket" "config" {
  #checkov:skip=CKV_AWS_144:Cross-region replication is out of scope for a single-account stack
  #checkov:skip=CKV2_AWS_62:No consumer for S3 event notifications on the Config history bucket
  #checkov:skip=CKV_AWS_18:Access logging for this bucket would need a second log bucket; recorded in policy-gate/exceptions
  #checkov:skip=CKV_AWS_145:SSE-S3 is used; AWS Config delivery to an SSE-KMS bucket needs extra key policy work, planned
  bucket = local.bucket_name
}

resource "aws_s3_bucket_public_access_block" "config" {
  bucket                  = aws_s3_bucket.config.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "config" {
  bucket = aws_s3_bucket.config.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "config" {
  bucket = aws_s3_bucket.config.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "config" {
  bucket = aws_s3_bucket.config.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "config" {
  bucket = aws_s3_bucket.config.id

  rule {
    id     = "retain-and-expire"
    status = "Enabled"
    filter {}

    transition {
      days          = 90
      storage_class = "STANDARD_IA"
    }

    noncurrent_version_expiration {
      noncurrent_days = 365
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "ConfigCheckBucket"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.config.arn]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceAccount"
      values   = [var.account_id]
    }
  }

  statement {
    sid       = "ConfigDelivery"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.config.arn}/AWSLogs/${var.account_id}/Config/*"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceAccount"
      values   = [var.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.config.arn, "${aws_s3_bucket.config.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "config" {
  bucket = aws_s3_bucket.config.id
  policy = data.aws_iam_policy_document.bucket.json
}

# --- recorder ------------------------------------------------------------------

data "aws_iam_policy_document" "assume_config" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${var.name}-config-recorder"
  assume_role_policy = data.aws_iam_policy_document.assume_config.json
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true # record IAM once, in the home region only
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name}-delivery"
  s3_bucket_name = aws_s3_bucket.config.bucket

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }

  depends_on = [aws_config_configuration_recorder.this, aws_s3_bucket_policy.config]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

# --- rules ---------------------------------------------------------------------

resource "aws_config_config_rule" "managed" {
  for_each = local.managed_rules

  name = each.value.name

  source {
    owner             = "AWS"
    source_identifier = each.value.id
  }

  depends_on = [aws_config_configuration_recorder.this]
}

output "rule_names" {
  description = "Config rule names by key."
  value       = { for k, r in aws_config_config_rule.managed : k => r.name }
}

output "bucket_name" {
  value = aws_s3_bucket.config.bucket
}
