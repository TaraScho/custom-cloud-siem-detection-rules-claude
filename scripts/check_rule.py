#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27"]
# ///
"""Check a native-HCL rule module before deployment. Exits 0 pass / 1 warn / 2 fail.

    uv run scripts/check_rule.py terraform/rules/<slug>

The module must contain main.tf declaring exactly one datadog_security_monitoring_rule
resource — that resource is the rule's source of truth, there is no committed rule.json.
Checks:

  1. module shape and Terraform formatting
  2. terraform validate
  3. `terraform plan` + `terraform show -json`, to reconstruct the API's camelCase rule shape
     from the planned resource attributes (needs real Datadog credentials — the provider
     calls the API during plan, not just apply)
  4. static lint of that reconstructed shape
  5. Datadog schema validation and mock-query test against that same reconstructed shape

Steps 3-5 require DD_API_KEY/DD_APP_KEY; --offline skips them and only checks 1-2.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import _common as c

PASS, WARN, FAIL = 0, 1, 2
_LABEL = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL"}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Inverse of the snake_case -> camelCase mapping the rule modules use in their HCL
# `resource "datadog_security_monitoring_rule"` blocks. This exists solely to reconstruct
# the API's writable JSON shape from a `terraform plan`, so dd_rule.py's validate/test
# subcommands (which speak the API's shape, not Terraform's) can be run against it.
TOP_LEVEL_MAP = {
    "name": "name",
    "enabled": "isEnabled",
    "type": "type",
    "message": "message",
    "tags": "tags",
    "has_extended_title": "hasExtendedTitle",
}
QUERY_MAP = {
    "name": "name",
    "query": "query",
    "aggregation": "aggregation",
    "data_source": "dataSource",
    "group_by_fields": "groupByFields",
    "has_optional_group_by_fields": "hasOptionalGroupByFields",
    "distinct_fields": "distinctFields",
    "metrics": "metrics",
    "indexes": "indexes",
}
CASE_MAP = {"name": "name", "status": "status", "condition": "condition", "notifications": "notifications"}
FILTER_MAP = {"action": "action", "query": "query"}
OPTIONS_MAP = {
    "detection_method": "detectionMethod",
    "evaluation_window": "evaluationWindow",
    "keep_alive": "keepAlive",
    "max_signal_duration": "maxSignalDuration",
    "decrease_criticality_based_on_env": "decreaseCriticalityBasedOnEnv",
}
NEW_VALUE_OPTIONS_MAP = {
    "forget_after": "forgetAfter",
    "learning_method": "learningMethod",
    "learning_duration": "learningDuration",
    "learning_threshold": "learningThreshold",
    "instantaneous_baseline": "instantaneousBaseline",
}
ANOMALY_DETECTION_OPTIONS_MAP = {
    "bucket_duration": "bucketDuration",
    "detection_tolerance": "detectionTolerance",
    "learning_duration": "learningDuration",
    "learning_period_baseline": "learningPeriodBaseline",
}
IMPOSSIBLE_TRAVEL_OPTIONS_MAP = {"baseline_user_locations": "baselineUserLocations"}


class Report:
    def __init__(self) -> None:
        self.worst = PASS
        self.lines: list[tuple[int, str]] = []

    def add(self, level: int, message: str) -> None:
        self.lines.append((level, message))
        self.worst = max(self.worst, level)

    def render(self) -> int:
        for level, message in self.lines:
            print(f"[{_LABEL[level]}] {message}")
        print(f"\n{_LABEL[self.worst]}")
        if self.worst == FAIL:
            print("Fix the FAIL items and re-run. Do not deploy.", file=sys.stderr)
        return self.worst


def run(command: list[str], cwd: Path | None = None) -> tuple[int, str]:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    return result.returncode, (result.stdout + result.stderr).strip()


def check_terraform(module_path: Path, report: Report) -> None:
    main_file = module_path / "main.tf"
    if not main_file.is_file():
        report.add(FAIL, f"{main_file} does not exist")
        return

    code, output = run(["terraform", "fmt", "-check", "."], cwd=module_path)
    if code != 0:
        report.add(WARN, f"terraform fmt: run `terraform -chdir={module_path} fmt`")
    else:
        report.add(PASS, "terraform fmt: formatted")

    code, output = run(["terraform", "validate", "-no-color"], cwd=module_path)
    if code != 0:
        if "please run \"terraform init\"" in output or "Missing required provider" in output:
            report.add(
                WARN,
                f"terraform validate: run `terraform -chdir={module_path} init -backend=false` "
                f"first\n{output}",
            )
        else:
            report.add(FAIL, f"terraform validate:\n{output}")
    else:
        report.add(PASS, "terraform validate: ok")


def _single(value):
    """Unwrap a singular nested block. The provider's JSON plan output represents even
    max-one blocks (options, new_value_options, ...) as a list; HCL only writes one."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _remap(obj: dict, mapping: dict[str, str]) -> dict:
    """snake_case Terraform attribute -> camelCase API field, dropping unset (null) values."""
    return {api_key: obj[tf_key] for tf_key, api_key in mapping.items() if obj.get(tf_key) is not None}


def rule_json_from_plan(module_path: Path, report: Report) -> dict | None:
    """Run `terraform plan` and reconstruct the API's rule JSON from its output.

    This requires real Datadog credentials — the provider calls the API during plan, not
    just apply. Nothing produced here is written to the module; it exists only in memory
    for the checks that follow.
    """
    # A rule module has no provider block of its own — that lives only in the root
    # terraform/providers.tf — so planning it standalone needs a transient one, plus the
    # Datadog credentials in the environment for the provider to actually authenticate.
    # Neither persists past this function: written before plan, removed in the finally.
    c.load_dotenv()
    plan_file = "check_rule.tfplan"
    provider_file = module_path / "check_rule_provider.tf"
    try:
        provider_file.write_text('provider "datadog" {}\n')
        code, output = run(
            ["terraform", "plan", "-no-color", "-input=false", f"-out={plan_file}"], cwd=module_path
        )
        if code != 0:
            missing = "DD_API_KEY" in output or "DD_APP_KEY" in output or "401" in output or "403" in output
            level = WARN if missing else FAIL
            note = " (no/invalid Datadog credentials)" if missing else ""
            report.add(level, f"terraform plan{note}:\n{output}")
            return None

        code, output = run(["terraform", "show", "-json", plan_file], cwd=module_path)
        if code != 0:
            report.add(FAIL, f"terraform show -json:\n{output}")
            return None
    finally:
        (module_path / plan_file).unlink(missing_ok=True)
        provider_file.unlink(missing_ok=True)

    plan = json.loads(output)
    changes = [
        rc for rc in plan.get("resource_changes", [])
        if rc.get("type") == "datadog_security_monitoring_rule"
    ]
    if len(changes) != 1:
        report.add(
            FAIL,
            f"expected exactly one datadog_security_monitoring_rule resource in this module's "
            f"plan, found {len(changes)}",
        )
        return None

    after = changes[0]["change"]["after"] or {}
    rule = _remap(after, TOP_LEVEL_MAP)
    rule["queries"] = [_remap(q, QUERY_MAP) for q in after.get("query") or []]
    rule["cases"] = [_remap(cs, CASE_MAP) for cs in after.get("case") or []]
    if after.get("filter"):
        rule["filters"] = [_remap(f, FILTER_MAP) for f in after["filter"]]

    options = _single(after.get("options"))
    if options:
        opts = _remap(options, OPTIONS_MAP)
        nvo = _single(options.get("new_value_options"))
        if nvo:
            opts["newValueOptions"] = _remap(nvo, NEW_VALUE_OPTIONS_MAP)
        ado = _single(options.get("anomaly_detection_options"))
        if ado:
            opts["anomalyDetectionOptions"] = _remap(ado, ANOMALY_DETECTION_OPTIONS_MAP)
        ito = _single(options.get("impossible_travel_options"))
        if ito:
            opts["impossibleTravelOptions"] = _remap(ito, IMPOSSIBLE_TRAVEL_OPTIONS_MAP)
        rule["options"] = opts

    return rule


def check_api(rule: dict, report: Report) -> None:
    script = Path(__file__).with_name("dd_rule.py")
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
        json.dump(rule, tmp)
        tmp_path = tmp.name
    try:
        for label in ("validate", "test"):
            code, output = run(["uv", "run", str(script), label, tmp_path])
            if code != 0:
                missing = "DD_API_KEY" in output or "DD_APP_KEY" in output
                level = WARN if missing else FAIL
                note = " (no Datadog credentials — this check was NOT performed)" if missing else ""
                report.add(level, f"dd_rule.py {label}{note}:\n{output}")
            else:
                report.add(PASS, f"dd_rule.py {label}: ok")
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def lint_rule(rule: dict, report: Report) -> None:
    """Check behavioral constraints that the Datadog schema does not enforce."""
    cases = rule.get("cases") or []
    ranks = [SEVERITY_ORDER.index(c_["status"]) for c_ in cases if c_.get("status") in SEVERITY_ORDER]
    if ranks != sorted(ranks):
        report.add(
            FAIL,
            "cases are not ordered highest severity first. The first matching case wins, so a "
            "broad low-severity case above a narrow high-severity one makes the high case "
            f"unreachable. Current order: {[c_.get('status') for c_ in cases]}",
        )
    else:
        report.add(PASS, "case ordering: highest severity first")

    method = (rule.get("options") or {}).get("detectionMethod", "threshold")
    for query in rule.get("queries") or []:
        fields = query.get("groupByFields") or []
        if len(fields) > 5:
            report.add(FAIL, f"groupByFields has {len(fields)} entries; the maximum is 5")
        if fields and not query.get("hasOptionalGroupByFields"):
            report.add(
                WARN,
                f"group-by {fields} with hasOptionalGroupByFields=false: any matching log "
                "missing one of those fields produces no signal. This is the most common "
                "cause of 'the query matches but the rule is silent'.",
            )
        if not query.get("query", "").strip():
            report.add(FAIL, "a query is empty")

    if method == "new_value":
        options = rule.get("options") or {}
        if options.get("evaluationWindow") not in (0, None):
            report.add(FAIL, "new_value requires options.evaluationWindow = 0")
        nvo = options.get("newValueOptions") or {}
        if not nvo:
            report.add(FAIL, "new_value requires options.newValueOptions")
        forget = nvo.get("forgetAfter")
        if isinstance(forget, int) and forget > 30:
            report.add(FAIL, f"newValueOptions.forgetAfter is {forget}; the maximum is 30 days")
        if nvo.get("learningMethod") == "duration" and nvo.get("learningThreshold") == 0:
            report.add(
                WARN,
                "learningThreshold is 0 but learningMethod is 'duration', so the threshold is "
                "ignored and the rule will still baseline. Set learningMethod to 'threshold' "
                "if you meant to alert on every new value.",
            )
        for query in rule.get("queries") or []:
            if query.get("aggregation") != "new_value":
                report.add(FAIL, "new_value requires query.aggregation = 'new_value'")
            if not query.get("metrics"):
                report.add(FAIL, "new_value requires query.metrics = ['@the.field']")
            if query.get("name"):
                report.add(FAIL, "new_value requires an empty query name")
        for case in cases:
            if case.get("condition"):
                report.add(FAIL, "new_value cases must have no condition")

    if any(case.get("notifications") for case in cases):
        report.add(WARN, "case notifications are non-empty; this repo manages routing separately")
    tags = rule.get("tags") or []
    if not any(t.startswith("managed_by:") for t in tags):
        report.add(WARN, "no managed_by: tag — the rule will be hard to find later")
    if not any(t.startswith("technique:") for t in tags):
        report.add(WARN, "no MITRE technique: tag — see detection-rule-writer's bundled reference")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("module", help="rule module directory containing main.tf")
    parser.add_argument(
        "--offline", action="store_true", help="skip the checks that require Datadog credentials"
    )
    args = parser.parse_args()
    report = Report()

    module_path = Path(args.module)
    if not module_path.is_dir():
        report.add(FAIL, f"{module_path} is not a directory")
    else:
        check_terraform(module_path, report)
        if args.offline:
            report.add(
                WARN,
                "--offline: skipped `terraform plan`, the lint, and the Datadog validate/test "
                "checks — all of them need live credentials because the provider calls the API "
                "during plan",
            )
        elif report.worst < FAIL:
            rule = rule_json_from_plan(module_path, report)
            if rule is not None:
                lint_rule(rule, report)
                check_api(rule, report)

    raise SystemExit(report.render())


if __name__ == "__main__":
    main()
