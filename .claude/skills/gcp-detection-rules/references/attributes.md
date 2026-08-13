# Google Cloud Audit Log fields in Datadog

Use `source:gcp.audited.resource` for Cloud Audit Logs. More specific resource-source tags may
also be present, but should not replace the audit source without verification.

## Core fields

| Meaning | Query field |
| --- | --- |
| Method | `@evt.name` or raw `@data.protoPayload.methodName` |
| Principal | `@usr.email`, `@usr.id`, or raw authentication info |
| Source IP | `@network.client.ip` |
| User agent | `@http.useragent` or raw request metadata |
| Project | `@resource.labels.project_id` |
| Log subtype | `@data.logSubType` |
| Raw payload | `@data.protoPayload.*` |

Useful raw paths include:

```text
@data.protoPayload.authenticationInfo.principalEmail
@data.protoPayload.authenticationInfo.principalSubject
@data.protoPayload.authenticationInfo.serviceAccountKeyName
@data.protoPayload.authorizationInfo[].granted
@data.protoPayload.authorizationInfo[].permission
@data.protoPayload.requestMetadata.callerIp
@data.protoPayload.requestMetadata.callerSuppliedUserAgent
@data.protoPayload.serviceName
@data.protoPayload.status.code
```

Method names are not uniformly qualified: examples include
`google.iam.admin.v1.ListServiceAccounts`, `v1.compute.instances.aggregatedList`, and
`GetProject`. Match the exact method observed in the target organization.

## Success, identity, and noise

Use raw `@data.protoPayload.status.code` when filtering success or failure: absent or `0`
generally means success and non-zero means failure. Confirm before relying on normalized OCSF
status fields because pipeline mappings can vary.

`@usr.email` commonly holds a human or service-account email. Group by it when populated. A
resource path inside `authorizationInfo` is optional for some methods and should not be a
required group-by without inspecting the target event.

Exclude a known IaC service account only after measuring its target-org volume. A broad
`*gserviceaccount.com` exclusion is appropriate only for rules intentionally limited to human
activity.

## Live tests

Identify the target with `gcloud config get-value project` and the active account with
`gcloud auth list --filter=status:ACTIVE`. For logging-sink detections, create and modify a
decoy sink; never touch the sink feeding Datadog. Policy Denied, System Event, and some
interactive scenarios require pre-existing platform conditions and may not be reproducible on
demand.
