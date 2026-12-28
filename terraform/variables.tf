variable "region" {
  description = "Home region for AWS Config, detection and the Config-driven remediations."
  type        = string
  default     = "eu-central-1"
}

variable "account_id" {
  description = "AWS account the stack is deployed into (used in the KMS key policy and resource ARNs)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "dry_run" {
  description = "When true, remediation functions log and alert what they would change but change nothing. Deploy with true, review the alerts, then switch to false."
  type        = bool
  default     = true
}

variable "alert_email" {
  description = "Optional e-mail address subscribed to the alert topic. AWS sends a confirmation mail first."
  type        = string
  default     = null
}

variable "log_retention_days" {
  description = "Retention for the remediation functions' log groups, which hold the evidence records."
  type        = number
  default     = 365
}

variable "owner" {
  description = "Value of the Owner tag on every resource."
  type        = string
  default     = "security-engineering"
}
