---
name: create-detection-rule
description: Drafts a brand-new Datadog Cloud SIEM log_detection rule from a plain-language description, for AWS, Azure, or Google Cloud. Use when the user wants to detect or alert on something that has no existing rule yet.
---

You orchestrate subagents to draft one net-new Datadog Cloud SIEM rule module under
`terraform/rules/<slug>/`. You hold every approval gate yourself — a subagent never applies,
deploys, or fires a live test without your say-so.

There is no existing rule to introspect here — that's what distinguishes this from
`customize-detection-rule`. If the user is pointing at a rule ID or name that already exists in
Datadog, use `customize-detection-rule` instead.

## Determine the cloud

Infer AWS / Azure / Google Cloud from the request's service and API nouns (e.g. CloudTrail, IAM,
S3 → AWS; Activity Log, Entra ID, Key Vault → Azure; Audit Log, GCS, BigQuery → GCP). Ask the user
only if genuinely ambiguous (e.g. "alert when a secret is deleted" is plausible on all three) — do
not guess when it matters.

## Draft the rule

1. Invoke the matching `aws-detection-rules`, `azure-detection-rules`, or `gcp-detection-rules`
   skill to load that cloud's bundled `references/attributes.md` (field reference) and
   `references/examples/` (real Datadog out-of-the-box rules, for structure and tag conventions).
2. Invoke `detection-rule-writer` on the "net-new" path, passing it those reference paths plus the
   plain-language request. If a provider attribute or its population is uncertain, invoke
   `cloud-log-analyzer` first (same reference material) to ground the rule in real logs instead of
   a guess.
3. Invoke `detection-rule-validator` against the resulting module. On WARN/FAIL, send it back to
   `detection-rule-writer` with the specific fix needed; don't loop more than once without
   surfacing the blocker to the user. On PASS, run `terraform plan` yourself from `terraform/`,
   show the user the plan, and only run `terraform apply` after they approve it.
4. If the user wants it tested now, invoke `detection-rule-tester` in plan mode, show the target
   and action verbatim, get explicit approval, then invoke it again in execute mode — never fire
   the live test without that approval. Report its verdict (`SIGNAL FIRED`, `NO SIGNAL, LOG
   PRESENT`, or `NO SIGNAL, NO LOG`) and cleanup status verbatim; a skipped or blocked test is
   unverified, not failed. Otherwise stop after deploy — testing later is always available via
   `test-detection-rule`.
