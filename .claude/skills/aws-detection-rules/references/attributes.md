# AWS CloudTrail fields in Datadog

Use `source:cloudtrail`. CloudTrail keys retain their original casing unless Datadog remaps
them. Confirm service-specific request fields against a real target-org log.

## Core fields

| Meaning | Query field |
| --- | --- |
| Event | `@evt.name` |
| Error | `@errorCode`, `@errorMessage`, or `@level:error` |
| Region | `@awsRegion` |
| Account receiving the call | `account` (tag, no `@`) |
| Source IP | `@network.client.ip` or raw `@sourceIPAddress` |
| Raw user agent | `@userAgent` |
| Parsed user agent | `@http.useragent` |

## Identity fields

```text
@userIdentity.type
@userIdentity.arn
@userIdentity.accountId
@userIdentity.principalId
@userIdentity.userName
@userIdentity.invokedBy
@userIdentity.sessionContext.sessionIssuer.arn
@userIdentity.sessionContext.sessionIssuer.userName
@userIdentity.session_name
```

Prefer the stable principal or session issuer over a per-session assumed-role ARN when grouping.
`@usr.id` and `@usr.name` may be useful Datadog remaps, but confirm that they are populated for
the identity type being detected.

## Request fields

Request parameters normally remain under `@requestParameters` with AWS's original casing.
Common examples include:

```text
IAM       @requestParameters.roleName  @requestParameters.policyArn
S3        @requestParameters.bucketName  @requestParameters.key
KMS       @requestParameters.keyId
Secrets   @requestParameters.secretId
STS       @requestParameters.roleArn  @requestParameters.roleSessionName
EC2       @requestParameters.instanceId  @requestParameters.groupId
```

CloudTrail contains service-specific variants, so copy the exact path from a matching log.

## Success, failure, and noise

Use `-@level:error` for successful calls when the target logs confirm that remap. Use
`@level:error`, `@errorCode:*`, or a specific error code for denied/failed attempts.

Common noise exclusions include service-generated calls and known automation identities:

```text
-@userIdentity.type:AWSService
-@userIdentity.invokedBy:("AWS Internal" OR cloudformation.amazonaws.com)
-@userAgent:(*Terraform* OR *Datadog*)
```

Do not add an organization-specific exclusion until real log volume identifies it. Broad
service exclusions are inappropriate for detections specifically targeting service activity.

## Live tests

Identify the target with `aws sts get-caller-identity`. For anti-forensics tests, create a
throwaway trail and stop or modify only that trail. Never touch the trail delivering logs to
Datadog. Some events require another account, AWS-generated activity, or a human console flow;
those remain unverified unless the required environment exists.
