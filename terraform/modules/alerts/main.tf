variable "name" {
  description = "Topic name."
  type        = string
}

variable "account_id" {
  description = "Account that administers the key."
  type        = string
}

variable "alert_email" {
  description = "Optional e-mail subscriber."
  type        = string
  default     = null
}

data "aws_iam_policy_document" "key" {
  #checkov:skip=CKV_AWS_111:Standard key policy: the account root administers the key and IAM policies delegate use
  #checkov:skip=CKV_AWS_356:In a key policy "*" refers to this key only
  #checkov:skip=CKV_AWS_109:Standard key policy: the account root administers the key and IAM policies delegate use
  statement {
    sid       = "AccountAdministersKey"
    actions   = ["kms:*"]
    resources = ["*"] # in a key policy, "*" means this key
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "alerts" {
  description             = "Encrypts the ${var.name} SNS topic"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.key.json
}

resource "aws_kms_alias" "alerts" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.alerts.key_id
}

resource "aws_sns_topic" "alerts" {
  name              = var.name
  kms_master_key_id = aws_kms_key.alerts.arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == null ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

output "topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "kms_key_arn" {
  value = aws_kms_key.alerts.arn
}
