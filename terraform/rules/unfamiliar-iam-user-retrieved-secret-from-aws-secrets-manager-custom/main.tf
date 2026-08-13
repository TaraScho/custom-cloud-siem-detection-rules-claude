resource "datadog_security_monitoring_rule" "this" {
  name               = "Unfamiliar IAM user retrieved secret from AWS Secrets Manager - Custom"
  enabled            = true
  type               = "log_detection"
  has_extended_title = true
  message            = file("${path.module}/message.md")

  tags = [
    "technique:T1555-credentials-from-password-stores",
    "iaas:aws",
    "tactic:TA0006-credential-access",
    "source:cloudtrail",
    "mitre_platform:iaas",
    "security:attack",
    "mitre_platform:cloud",
    "managed_by:claude-skill",
  ]

  query {
    query                        = "service:cloudtrail @eventSource:secretsmanager.amazonaws.com @evt.name:GetSecretValue @userIdentity.type:IAMUser"
    aggregation                  = "new_value"
    data_source                  = "logs"
    group_by_fields              = ["@evt.name"]
    has_optional_group_by_fields = true
    metrics                      = ["@userIdentity.arn"]
  }

  case {
    status = "low"
  }

  options {
    detection_method                  = "new_value"
    evaluation_window                 = 0
    keep_alive                        = 3600
    max_signal_duration               = 86400
    decrease_criticality_based_on_env = true

    new_value_options {
      forget_after       = 28
      learning_method    = "duration"
      learning_duration  = 0
      learning_threshold = 0 # provider defaults this to 0 regardless; kept explicit for clarity
    }
  }
}

output "id" {
  description = "Datadog rule ID."
  value       = datadog_security_monitoring_rule.this.id
}
