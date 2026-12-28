# One remediation: an EventBridge rule, a Lambda function packaged from source,
# its own least-privilege role and log group.

variable "name" {
  description = "Function name."
  type        = string
}

variable "description" {
  description = "Function description."
  type        = string
}

variable "source_dir" {
  description = "Directory containing handler.py."
  type        = string
}

variable "common_dir" {
  description = "Directory containing guardrail.py, packaged with every function."
  type        = string
}

variable "event_pattern" {
  description = "EventBridge event pattern (as an object)."
  type        = any
}

variable "policy_statements" {
  description = "IAM statements for the function's remediation actions."
  type = list(object({
    sid       = string
    actions   = list(string)
    resources = list(string)
  }))
}

variable "sns_topic_arn" {
  description = "Alert topic."
  type        = string
}

variable "kms_key_arn" {
  description = "Key that encrypts the alert topic."
  type        = string
}

variable "dry_run" {
  description = "Pass DRY_RUN to the function."
  type        = bool
}

variable "log_retention_days" {
  description = "Log retention."
  type        = number
}

data "archive_file" "package" {
  type        = "zip"
  output_path = "${path.root}/.build/${var.name}.zip"

  source {
    content  = file("${var.source_dir}/handler.py")
    filename = "handler.py"
  }

  source {
    content  = file("${var.common_dir}/guardrail.py")
    filename = "guardrail.py"
  }
}

resource "aws_cloudwatch_log_group" "this" {
  #checkov:skip=CKV_AWS_158:Log records hold resource IDs and decisions, no secrets; KMS for logs is planned
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = var.name
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "permissions" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.this.arn}:*"]
  }

  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [var.sns_topic_arn]
  }

  statement {
    sid       = "EncryptAlerts"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [var.kms_key_arn]
  }

  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"] # X-Ray does not support resource-level permissions
  }

  dynamic "statement" {
    for_each = var.policy_statements
    content {
      sid       = statement.value.sid
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_policy" "this" {
  name   = var.name
  policy = data.aws_iam_policy_document.permissions.json
}

resource "aws_iam_role_policy_attachment" "this" {
  role       = aws_iam_role.this.name
  policy_arn = aws_iam_policy.this.arn
}

resource "aws_lambda_function" "this" {
  #checkov:skip=CKV_AWS_117:The function only calls public AWS APIs; a VPC adds NAT cost and no isolation benefit here
  #checkov:skip=CKV_AWS_116:EventBridge retries failed invocations; a DLQ is planned with the alerting runbook
  #checkov:skip=CKV_AWS_272:Code signing needs AWS Signer and a signing profile; planned
  #checkov:skip=CKV_AWS_173:Environment holds only a topic ARN and a mode flag, no secrets
  function_name                  = var.name
  description                    = var.description
  role                           = aws_iam_role.this.arn
  runtime                        = "python3.12"
  handler                        = "handler.lambda_handler"
  filename                       = data.archive_file.package.output_path
  source_code_hash               = data.archive_file.package.output_base64sha256
  timeout                        = 30
  memory_size                    = 128
  reserved_concurrent_executions = 5

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      SNS_TOPIC_ARN = var.sns_topic_arn
      DRY_RUN       = tostring(var.dry_run)
    }
  }

  depends_on = [aws_cloudwatch_log_group.this, aws_iam_role_policy_attachment.this]
}

resource "aws_cloudwatch_event_rule" "this" {
  name          = var.name
  description   = var.description
  event_pattern = jsonencode(var.event_pattern)
}

resource "aws_cloudwatch_event_target" "this" {
  rule = aws_cloudwatch_event_rule.this.name
  arn  = aws_lambda_function.this.arn

  retry_policy {
    maximum_retry_attempts       = 3
    maximum_event_age_in_seconds = 3600
  }
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.this.arn
}

output "function_name" {
  value = aws_lambda_function.this.function_name
}
