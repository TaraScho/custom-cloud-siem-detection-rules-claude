#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27"]
# ///
"""Poll Datadog for the signal a fired event should have produced, and diagnose failures.

    uv run scripts/verify_signal.py --rule-id <id> --log-query '<query>' \\
        --since <ISO8601 timestamp printed by test.sh --confirm> [--timeout 1200]

Polls the security signals API on a backoff. If no signal appears before the timeout, falls
back to the Logs API to work out *why*, reporting one of:

  SIGNAL FIRED               the rule works end to end
  NO SIGNAL, LOG PRESENT     the audit-log event reached Datadog but the rule did not fire;
                             inspect the raw log and rule configuration
  NO SIGNAL, NO LOG          the event never reached Datadog — pipeline/integration issue,
                             not a rule bug
"""

import argparse
import time
from datetime import datetime, timedelta

import _common as c

SIGNALS = "/api/v2/security_monitoring/signals/search"
LOGS = "/api/v2/logs/events/search"


def search_signals(query: str, start: str, limit: int = 10) -> list[dict]:
    body = {
        "filter": {"query": query, "from": start, "to": "now"},
        "page": {"limit": limit},
        "sort": "-timestamp",
    }
    response = c.request("POST", SIGNALS, json_body=body, expect=(200,))
    return (response or {}).get("data", [])


def search_logs(query: str, start: str, limit: int = 5) -> list[dict]:
    body = {
        "filter": {"query": query, "from": start, "to": "now"},
        "page": {"limit": limit},
        "sort": "-timestamp",
    }
    response = c.request("POST", LOGS, json_body=body, expect=(200,))
    return (response or {}).get("data", [])


def describe_signal(signal: dict) -> str:
    attributes = signal.get("attributes", {})
    inner = attributes.get("attributes", {}) or {}
    workflow = inner.get("workflow", {}) if isinstance(inner.get("workflow"), dict) else {}
    severity = workflow.get("severity") or inner.get("status") or attributes.get("status", "?")
    title = inner.get("title") or attributes.get("message", "(no title)")
    return f"[{severity}] {title}  (signal {signal.get('id')})"


def diagnose(log_query: str, start: str) -> int:
    """Work out why no signal appeared. Returns a process exit code."""
    print("\n--- no signal within the timeout; checking whether the log arrived")

    logs = search_logs(log_query, start)
    if logs:
        print("\nNO SIGNAL, LOG PRESENT")
        print(f"  {len(logs)} log(s) matched: {log_query}")
        for log in logs:
            attributes = log.get("attributes", {})
            print(f"    {attributes.get('timestamp')}  {attributes.get('service')}")
        print(
            "\n  Compare the rule with the raw matching log. Check query terms, threshold,\n"
            "  group-by population, new-value learning, and enabled state."
        )
        return 2

    print("\nNO SIGNAL, NO LOG")
    print(f"  Nothing matched: {log_query}")
    print(
        "\n  The event never reached Datadog, so the rule was never given a chance.\n"
        "  Check audit logging, integration forwarding, index filters, query source, and\n"
        "  delivery delay. The rule remains unverified."
    )
    return 3


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--rule-id", required=True)
    parser.add_argument("--log-query", required=True, help="broad query identifying the event")
    parser.add_argument(
        "--since", required=True, help="ISO8601 timestamp printed by test.sh --confirm"
    )
    parser.add_argument(
        "--timeout", type=int, default=1200, help="seconds to poll before diagnosing (20 min)"
    )
    args = parser.parse_args()

    try:
        fired_at = datetime.fromisoformat(args.since.replace("Z", "+00:00"))
    except ValueError:
        c.die(f"--since {args.since!r} is not a valid ISO8601 timestamp")

    start = (fired_at - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
    query = f"@workflow.rule.id:{args.rule_id}"

    print(f"rule    : {args.rule_id}")
    print(f"fired   : {args.since}")
    print(f"query   : {query}")
    print(f"timeout : {args.timeout}s")

    deadline = time.monotonic() + args.timeout
    delay = 30
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        signals = search_signals(query, start)
        if signals:
            print(f"\nSIGNAL FIRED after {attempt} poll(s)")
            for signal in signals:
                print(f"  {describe_signal(signal)}")
            app = c.api_base().replace("://api.", "://app.")
            print(f"\n  {app}/security?query={query}")
            return
        remaining = int(deadline - time.monotonic())
        print(f"  poll {attempt}: no signal yet, {remaining}s left; sleeping {delay}s")
        time.sleep(min(delay, max(remaining, 1)))
        delay = min(delay * 2, 120)

    raise SystemExit(diagnose(args.log_query, start))


if __name__ == "__main__":
    main()
