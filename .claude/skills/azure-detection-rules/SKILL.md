---
name: azure-detection-rules
description: Provides Azure Activity Log field reference and Datadog Cloud SIEM rule-authoring conventions for Azure. Invoked internally by create-detection-rule, customize-detection-rule, and test-detection-rule whenever a request concerns Azure; also usable directly for a standalone question about Azure audit-log fields or rule conventions.
---

This is a capability skill, not a workflow — it doesn't create, deploy, or test rules itself.
`create-detection-rule`, `customize-detection-rule`, and `test-detection-rule` are the
user-facing entry points; they invoke this skill once they've determined a request concerns
Azure, to load the knowledge below into context before calling `detection-rule-writer`,
`cloud-log-analyzer`, or `detection-rule-tester`.

Bundled with this skill: `references/attributes.md` (Azure Activity Log field reference) and
`references/examples/` (real Datadog out-of-the-box Azure rules, for structure and tag
conventions). Rule schema and authoring conventions live in `detection-rule-writer`'s
own instructions; the `test.sh` contract lives in `detection-rule-tester`'s.
