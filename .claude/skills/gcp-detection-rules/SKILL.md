---
name: gcp-detection-rules
description: Provides Google Cloud Audit Log field reference and Datadog Cloud SIEM rule-authoring conventions for Google Cloud. Invoked internally by create-detection-rule, customize-detection-rule, and test-detection-rule whenever a request concerns Google Cloud; also usable directly for a standalone question about GCP audit-log fields or rule conventions.
---

This is a capability skill, not a workflow — it doesn't create, deploy, or test rules itself.
`create-detection-rule`, `customize-detection-rule`, and `test-detection-rule` are the
user-facing entry points; they invoke this skill once they've determined a request concerns
Google Cloud, to load the knowledge below into context before calling `detection-rule-writer`,
`cloud-log-analyzer`, or `detection-rule-tester`.

Bundled with this skill: `references/attributes.md` (Google Cloud Audit Log field reference) and
`references/examples/` (real Datadog out-of-the-box GCP rules, for structure and tag
conventions). Rule schema and authoring conventions live in `detection-rule-writer`'s
own instructions; the `test.sh` contract lives in `detection-rule-tester`'s.
