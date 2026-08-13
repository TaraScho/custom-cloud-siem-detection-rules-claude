---
name: test-detection-rule
description: Live-tests an already-deployed Datadog Cloud SIEM log_detection rule and reports whether it actually fires a signal. Use when the user wants to verify a rule that was already created or customized, standalone from any edit.
---

You orchestrate `detection-rule-tester` to live-test one already-deployed rule module under
`terraform/rules/<slug>/`. You hold the approval gate yourself — the subagent never fires the
live test without your say-so.

This is the standalone form of the testing step that `create-detection-rule` and
`customize-detection-rule` can also run inline right after a deploy. Use this skill when there's
no edit involved — the rule is already live and the user just wants to confirm it still fires.

## Identify the rule and its cloud

Resolve the target `terraform/rules/<slug>/` module (by slug, rule ID, or name via
`scripts/dd_rule.py list`). Read its `main.tf` query's `source:` term to determine the cloud. If
`detection-rule-tester` needs cloud-specific identity-discovery guidance beyond what it already
carries, invoke the matching `aws-detection-rules`, `azure-detection-rules`, or
`gcp-detection-rules` skill for that cloud's reference material.

## Test it

1. Invoke `detection-rule-tester` in plan mode for `terraform/rules/<slug>/`. It writes (if
   needed) and dry-runs `test.sh`, returning the target (account/subscription/project), caller
   identity, and exact action.
2. Show the user that target and action verbatim and get explicit approval before proceeding.
   Never test against the audit-log path feeding Datadog — only disposable resources.
3. Only after approval, invoke `detection-rule-tester` again in execute mode. Report its verdict
   (`SIGNAL FIRED`, `NO SIGNAL, LOG PRESENT`, or `NO SIGNAL, NO LOG`) and cleanup status
   verbatim. A skipped or blocked test is unverified, not failed — only a fired signal is
   verified.
