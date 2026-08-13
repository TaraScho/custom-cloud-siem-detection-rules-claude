## Goal
Detect when an IAM user retrieves secrets from AWS Secrets Manager for the first time.

## Strategy
This rule monitors the [`GetSecretValue`][1] CloudTrail API calls to detect when a secret is retrieved. It generates a security signal on any IAM identity accessing Secrets Manager that has not been seen making this call before, with no baseline learning period.

## Triage and response
1. Determine whether the IAM user: `{{@userIdentity.arn}}` is expected to access the Secrets Manager and the secrets within `@requestParameters.secretId`.
2. If the action is legitimate, consider including the user in a suppression list. See [Best practices for creating detection rules with Datadog Cloud SIEM][2] for more information.
3. If the action shouldn't have happened:
   * Contact the user: `{{@userIdentity.arn}}` and see if they made the API call.
   * Use the Cloud SIEM - User Investigation dashboard to see if the user `{{@userIdentity.arn}}` has taken other actions.
   * Use the Cloud SIEM - IP Investigation dashboard to see if there's more traffic from the IP `{{@network.client.ip}}`.
4. If the results of the triage indicate that an attacker has taken the action, begin your company's incident response process as well as an investigation.

[1]: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html
[2]: https://www.datadoghq.com/blog/writing-datadog-security-detection-rules/#fine-tune-security-signals-to-reduce-noise
