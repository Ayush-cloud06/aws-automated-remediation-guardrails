variable "region" {
  description = "Region for the Security Hub standard ARN."
  type        = string
}

resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:Single-account stack; organization-wide GuardDuty belongs to the landing zone
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_securityhub_account" "this" {
  enable_default_standards = false
}

# Regional ARN: the region-less form is only valid for CIS v1.2.0.
resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

output "guardduty_detector_id" {
  value = aws_guardduty_detector.this.id
}
