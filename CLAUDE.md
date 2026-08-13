# Repository contract

This repository manages custom Datadog Cloud SIEM `log_detection` rules for AWS, Azure, and
Google Cloud.

- Each `terraform/rules/<slug>/` directory is one self-contained rule module: a `main.tf`
  declaring one native `datadog_security_monitoring_rule` resource (the durable source of
  truth — no shared adapter module, no committed rule.json), its own `versions.tf`, and a
  `message.md` when the message is long-form. `scripts/check_rule.py` derives the API's JSON
  shape from `terraform plan` on demand, purely to call Datadog's validate/test endpoints.
- Export existing rules with `scripts/dd_rule.py export`, then translate the API JSON into that
  module's native HCL by hand; remove server-managed identity fields.
- Clone Datadog out-of-the-box rules. Never edit one in place.
- Validate before apply. Keep `notifications` empty; routing is managed separately.
- Use real target-org logs when a provider attribute is uncertain. Do not invent paths.
- A live test requires a disposable cloud target and explicit approval after showing the target
  and generated action. Never alter the audit-log path feeding Datadog.
- Report only user decisions, safety approval details, validation results, and outcomes. Do not
  narrate internal reasoning, discarded approaches, or routine command transcripts.
- Report skipped or pipeline-blocked live tests as unverified. Only a fired signal is verified.

Use `create-detection-rule` to draft a net-new rule from scratch, `customize-detection-rule` to
change a rule that already exists in Datadog (out-of-the-box or already custom — the skill
checks which via `dd_rule.py get` and clones or edits in place accordingly), and
`test-detection-rule` to live-test a rule that's already deployed. These three Skills are the
only user-facing entry points — no slash commands. Each one determines the target cloud (AWS,
Azure, or Google Cloud) from the rule's own source when one already exists, or from the request
otherwise — asking the user only if genuinely ambiguous — then invokes the matching
`aws-detection-rules`, `azure-detection-rules`, or `gcp-detection-rules` skill internally for
that cloud's audit-log field knowledge and rule-authoring conventions
(`references/attributes.md`, `references/examples/`, both bundled inside that cloud skill).
Those three cloud skills are capability modules, not user-facing entry points. From there the
intent skill orchestrates the shared subagents (`.claude/agents/`) for drafting, validation,
testing, and log lookups — each subagent carries its own domain knowledge (rule schema and
authoring conventions in `detection-rule-writer`, the `test.sh` contract in
`detection-rule-tester`) rather than pointing at shared docs elsewhere in the repo. A subagent
never applies, deploys, or fires a live test without the calling Skill's approval gate.
