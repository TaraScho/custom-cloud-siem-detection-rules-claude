# Custom Datadog Cloud SIEM detection rules

**Status: work in progress**, sample code similar to the examples shown in [this video](https://www.youtube.com/watch?v=sbwYAnbf7NU) (November 2025), but I evolved the workflow a few times since then. At the time of the video, Claude Skills were brand new and I still heavily used Claude slash commands which are now out of vogue. The work that was done by Claude Commands in the video is done by Claude skills in this repo. You can still use syntax like `customize-detection-rule` in your terminal.

> [!IMPORTANT]
> I now mostly use the [Datadog MCP server](https://docs.datadoghq.com/mcp_server/tools/) for this type of work instead — specifically
> [`create_datadog_security_detection_rule`](https://docs.datadoghq.com/mcp_server/tools/#create_datadog_security_detection_rule) and
> [`update_datadog_security_detection_rule`](https://docs.datadoghq.com/mcp_server/tools/#update_datadog_security_detection_rule).
> It handles real cloud audit-log data much more smoothly than this repo's skill/subagent setup. This repo is kept
> for reference and for cases that want Terraform-tracked rules.

Claude Code workflows for creating, updating, validating, and optionally live-testing custom
Datadog Cloud SIEM log-detection rules for AWS, Azure, and Google Cloud. Each rule is a
self-contained Terraform module under `terraform/rules/<slug>/` — a native
`datadog_security_monitoring_rule` resource is its source of truth, with no shared adapter
module and no committed rule.json.

## Setup

Install Python 3.11+, [uv](https://docs.astral.sh/uv/), Terraform 1.5+, and the CLI for the
clouds you use (`aws`, `az`, or `gcloud`).

```bash
cp .env.example .env
# Set DD_API_KEY, DD_APP_KEY, DD_SITE — app key needs rule read/write, signal read, log read.
uv run scripts/dd_rule.py list --limit 5
```

Cloud credentials come from each CLI's active profile or login.

## Example Usage

Start Claude Code in this directory and describe the outcome you want:

> Customize detection rule abc-123 (unfamiliar IAM user retrieved secret from AWS Secrets
> Manager) to detect on every new identity instead of learning over 7 days. Deploy and test it.

Three Skills are the entry points — `create-detection-rule`, `customize-detection-rule`,
`test-detection-rule` — each determining the target cloud and invoking the matching
`aws-detection-rules`, `azure-detection-rules`, or `gcp-detection-rules` skill internally, then
orchestrating shared subagents under `.claude/agents/` for drafting, validation, log lookups, and
live testing.

## Safety

**Live tests must only run against disposable sandbox cloud accounts, subscriptions, or
projects** — never a real/production environment. The test runner shows the active target,
caller, and complete action, does nothing without `--confirm`, and always attempts cleanup.
Nothing in this repo verifies your configured cloud profile is actually a sandbox — that's on
you. Never test audit-log tampering against the trail, diagnostic setting, or sink that feeds
Datadog — use a disposable decoy instead.

## Repository layout

```text
.claude/skills/create|customize|test-detection-rule/   the three user-facing entry points
.claude/skills/<cloud>-detection-rules/  capability skill per cloud, with bundled
                                          references/attributes.md and references/examples/
.claude/agents/                          subagents the skills orchestrate
scripts/                                 Datadog tooling: validation, signal verification
terraform/rules/<slug>/                  one self-contained module per managed rule
```

## Scope

Datadog `log_detection` rules only. Signal-correlation and sequence-detection rules are out of
scope.
