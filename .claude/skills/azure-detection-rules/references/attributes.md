# Azure fields in Datadog

Azure uses multiple sources. Entra ID logs use `source:azure.activedirectory`; Azure Activity
Log events use a provider source such as `source:azure.authorization`, `azure.storage`, or
`azure.keyvault`. Confirm the source and field casing against the target Datadog organization.

## Entra ID

| Meaning | Query field |
| --- | --- |
| Category | `@evt.category` (`SignInLogs`, `AuditLogs`, or `ServicePrincipalSignInLogs`) |
| Event | `@evt.name` |
| Human identity | `@usr.email` or `@usr.id` |
| Outcome | `@evt.outcome` (commonly lowercase `success` for sign-ins) |
| Source IP | `@network.client.ip` |
| Tenant | `@tenantId` |
| Raw payload | `@properties.*` |

Audit events may identify an application rather than a human under
`@properties.initiatedBy.app.servicePrincipalId`. Confirm which actor field is populated before
using it as a group-by.

## Azure Activity Log

| Meaning | Query field |
| --- | --- |
| Operation | `@evt.name` or `@operationName` |
| Category | `@evt.category` or `@category` |
| Outcome | `@evt.outcome` or `@resultType` |
| Source IP | `@network.client.ip` or `@callerIpAddress` |
| Resource | `@resourceId` and `@resource_name` |
| Tenant | `@tenantId` |
| Raw details | `@properties.*` and `@identity.*` |

Activity Log operation names may be uppercased, for example
`MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE`. Outcome values commonly use `Success` with a
capital S, unlike Entra sign-in logs. Copy the observed value.

The caller may be stored in JWT claims under `@identity.claims.*`; `@usr.id` can instead refer
to a target principal. For identity-sensitive rules, inspect one full event before selecting
the group-by.

## Noise and live tests

Scope queries to the specific Azure source and category. Exclude known automation or Microsoft
first-party principals only after measuring their volume in the target tenant.

Identify the target with `az account show`. Use disposable subscriptions. To test diagnostic
setting removal, create and delete a decoy diagnostic setting; never alter the setting that
feeds Datadog. Interactive MFA, Identity Protection risk, and cross-tenant scenarios require
their corresponding real environments and cannot be reliably manufactured with `az` alone.
