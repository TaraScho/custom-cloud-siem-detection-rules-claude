---
name: customize-detection-rule
description: Changes a Datadog Cloud SIEM log_detection rule that already exists — an out-of-the-box default rule or one already custom — for AWS, Azure, or Google Cloud. Use when the user wants to tune, retune, rescope, or otherwise edit a specific existing rule (by ID, name, or module).
---

You orchestrate subagents to change one existing Datadog Cloud SIEM rule module under
`terraform/rules/<slug>/`. You hold every approval gate yourself — a subagent never applies,
deploys, or fires a live test without your say-so.

If there's no existing rule to point at — the user wants something new — use
`create-detection-rule` instead.

## Identify the rule and resolve the safe path

1. Resolve the target: a rule ID, a rule name (look it up with `scripts/dd_rule.py list`), or an
   existing `terraform/rules/<slug>/` module.
2. Run `scripts/dd_rule.py get --id <id>` to fetch its current JSON. Its stderr `NOTE` tells you
   whether it's a Datadog out-of-the-box (default) rule or already custom — this is a mechanical
   check, not something to ask the user about. The safe path follows directly:
   - **Out-of-the-box** → clone it into a new custom rule; the original stays enabled unless the
     user explicitly asks to disable it.
   - **Already custom, tracked in `terraform/rules/<slug>/`** → edit it in place.
   - **Already custom, not yet tracked here** → adopt it: export its JSON, translate it into the
     module's native HCL, add a temporary import block, require a no-change import plan, then
     remove the import block.
3. Read the target cloud straight off the fetched JSON's query `source:` term (e.g. `cloudtrail`
   → AWS) — authoritative, not guessed.

## Draft the change

1. Invoke the matching `aws-detection-rules`, `azure-detection-rules`, or `gcp-detection-rules`
   skill to load that cloud's bundled `references/attributes.md` and `references/examples/`.
2. Invoke `detection-rule-writer`, telling it which of the three safe paths above applies, passing
   the exported JSON, the reference material, and the plain-language change. If a provider
   attribute or its population is uncertain, invoke `cloud-log-analyzer` first (same reference
   material) to ground the change in real logs instead of a guess.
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
