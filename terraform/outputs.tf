output "alert_topic_arns" {
  description = "SNS topics that receive every guardrail decision."
  value = {
    home      = module.alerts.topic_arn
    us_east_1 = module.alerts_us_east_1.topic_arn
  }
}

output "config_rules" {
  description = "AWS Config rules created by the stack."
  value       = module.config.rule_names
}

output "remediation_functions" {
  description = "Lambda functions and the mode they run in."
  value = {
    s3_public_access = module.s3_public_access.function_name
    sg_open_ssh      = module.sg_open_ssh.function_name
    root_access_key  = module.root_access_key.function_name
    dry_run          = var.dry_run
  }
}
