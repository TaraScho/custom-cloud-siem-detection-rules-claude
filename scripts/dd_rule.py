#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27"]
# ///
"""Manage Datadog Cloud SIEM detection rules.

  validate  <json>                   schema-check without creating anything (204 = ok)
  test      <json> [--payload]       run the rule against a mock log event
  get       --id <id>                fetch a rule as JSON; reports whether it is OOTB
  list      [--query] [--limit]      list rules: id, enabled, default/custom, name
  export    --id <id> [-o path]      emit writable API JSON for an existing rule
  logs      --query <q>              search raw logs (does this query match anything?)

Each rule module's native HCL `datadog_security_monitoring_rule` resource is the source of
truth — there is no committed rule.json. `validate` and `test` take Datadog's API JSON shape
because that's the endpoints' contract, not because it's a committed artifact: check_rule.py
derives that JSON on the fly from `terraform plan` and hands it to this script as a temp file.
`export` is for the one other place raw API JSON is useful: pulling an existing OOTB or
custom rule so its fields can be translated into a new rule module's HCL by hand.

All subcommands read DD_API_KEY / DD_APP_KEY / DD_SITE from the environment or .env.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import _common as c

RULES = "/api/v2/security_monitoring/rules"


def load_rule(path: str) -> dict:
    file = Path(path)
    if not file.is_file():
        c.die(f"{path} does not exist")
    try:
        rule = json.loads(file.read_text())
    except json.JSONDecodeError as exc:
        c.die(f"{path} is not valid JSON: {exc}")
    if not isinstance(rule, dict):
        c.die(f"{path} must contain a JSON object, got {type(rule).__name__}")
    if "data" in rule and "attributes" in rule.get("data", {}):
        c.die(
            f"{path} uses the JSON:API data/attributes envelope. Detection rules take a "
            "flat rule object — that envelope is only for suppressions."
        )
    for key in ("queries", "cases", "options", "name", "type"):
        if key not in rule:
            c.die(f"{path} is missing the required top-level key {key!r}")
    return rule


def slug_for(rule: dict) -> str:
    """Directory-safe slug derived from the rule name."""
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", rule["name"].lower())).strip("-")


def cmd_validate(args) -> None:
    rule = load_rule(args.rule)
    c.request("POST", f"{RULES}/validation", json_body=rule, expect=(204,))
    print(f"valid: {rule['name']}")


_TERM = re.compile(
    r"""(?P<neg>-)?                 # optional negation
        (?P<key>[@\w.\-]+):         # attribute or tag name
        (?:                         # value, one of:
          \((?P<group>[^)]*)\)      #   an OR group
          |"(?P<quoted>[^"]*)"      #   a quoted string
          |(?P<bare>[^\s)]+)        #   a bare token
        )""",
    re.VERBOSE,
)

_RESERVED = {"source", "service", "host", "hostname", "status"}


def _first_alternative(value: str) -> str:
    """From an OR group, take the first alternative. `(A OR B)` -> `A`."""
    return re.split(r"\s+OR\s+", value.strip())[0].strip().strip('"')


def _concretise(value: str) -> str:
    """Replace wildcards with something literal so the payload has a real value."""
    if "*" not in value:
        return value
    concrete = value.replace("*", "wildcard")
    return concrete or "wildcard"


def _set_default_attribute(attributes: dict, path: str, value: str) -> None:
    """Set attributes.<path> to value, but only where nothing is already there.

    `path` is an `@`-prefixed dotted attribute path, e.g. `@userIdentity.arn`. Existing
    structure from the query terms is never overwritten — this only fills in fields the
    query terms didn't already touch.
    """
    if not path.startswith("@"):
        return
    node = attributes
    parts = path[1:].split(".")
    for part in parts[:-1]:
        nxt = node.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            node[part] = nxt
        node = nxt
    node.setdefault(parts[-1], value)


def synthetic_payload(rule: dict) -> dict:
    """Build a mock log event from the rule's first query.

    The point is to catch attribute-path typos in seconds rather than after a 15-minute
    round trip through a real cloud. It is not a substitute for the live test.
    """
    first_query = rule["queries"][0]
    query = first_query["query"]
    payload: dict = {}
    attributes: dict = {}
    tags: list[str] = []

    for match in _TERM.finditer(query):
        if match.group("neg"):
            continue
        key = match.group("key")
        if match.group("group") is not None:
            value = _first_alternative(match.group("group"))
        elif match.group("quoted") is not None:
            value = match.group("quoted")
        else:
            value = match.group("bare")
        value = _concretise(value)
        if not value:
            continue

        if key.startswith("@"):
            node = attributes
            parts = key[1:].split(".")
            for part in parts[:-1]:
                nxt = node.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[part] = nxt
                node = nxt
            node[parts[-1]] = value
        elif key == "source":
            payload["ddsource"] = value
        elif key == "service":
            payload["service"] = value
        elif key in ("host", "hostname"):
            payload["hostname"] = value
        elif key not in _RESERVED:
            tags.append(f"{key}:{value}")

    # groupByFields/metrics/distinctFields drive aggregation (new_value in particular) but
    # aren't necessarily query terms — e.g. a new_value rule's metrics field is what's being
    # tracked as new, not something the query filters on. Without a value there, Datadog's
    # test endpoint won't treat the event as a match candidate at all.
    for field_list_key in ("groupByFields", "metrics", "distinctFields"):
        for path in first_query.get(field_list_key) or []:
            _set_default_attribute(attributes, path, "synthetic-value")

    payload.update(attributes)
    if tags:
        payload["ddtags"] = ",".join(tags)
    payload.setdefault("message", f"synthetic test event for {rule['name']}")
    return payload


def cmd_test(args) -> None:
    rule = load_rule(args.rule)
    if args.payload:
        payload = json.loads(Path(args.payload).read_text())
    else:
        payload = synthetic_payload(rule)
        print("using generated mock payload:")
        c.print_json(payload)
    body = {
        "rule": rule,
        "ruleQueryPayloads": [{"index": 0, "expectedResult": True, "payload": payload}],
    }
    response = c.request("POST", f"{RULES}/test", json_body=body, expect=(200,))
    results = (response or {}).get("results", [])
    if results and all(results):
        print(f"\nmatched: query 0 of {rule['name']!r} matches the payload")
        return
    print(f"\nNO MATCH: results={results}", file=sys.stderr)
    print(
        "The query did not match the payload, which means the query is wrong — this is\n"
        "always a rule bug, never a data problem. Check attribute paths and casing against\n"
        "the cloud skill's bundled references/attributes.md. If the rule's logic genuinely\n"
        "needs a payload this generator can't express, hand-write one and pass --payload.",
        file=sys.stderr,
    )
    raise SystemExit(2)


def cmd_get(args) -> None:
    rule = c.request("GET", f"{RULES}/{args.id}", expect=(200,))
    if rule.get("isDefault"):
        print(
            f"NOTE: {args.id} is a Datadog out-of-the-box rule. Datadog restricts what can be\n"
            "      changed on default rules — clone it to a new custom rule instead of\n"
            "      editing in place. See the per-cloud detection-rules skill.",
            file=sys.stderr,
        )
    else:
        print(f"NOTE: {args.id} is a custom rule; it can be edited in place.", file=sys.stderr)
    c.print_json(rule)


def cmd_list(args) -> None:
    response = c.request(
        "GET", RULES, params={"page[size]": args.limit, "page[number]": 0}, expect=(200,)
    )
    rules = response.get("data", [])
    if args.query:
        needle = args.query.lower()
        rules = [
            r
            for r in rules
            if needle in (r.get("name") or "").lower()
            or any(needle in t.lower() for t in (r.get("tags") or []))
        ]
    for rule in rules:
        state = "enabled " if rule.get("isEnabled") else "disabled"
        default = "default" if rule.get("isDefault") else "custom "
        print(f"{rule.get('id'):24} {state} {default} {rule.get('name')}")
    print(f"\n{len(rules)} rule(s)")


WRITABLE_RULE_FIELDS = (
    "name",
    "isEnabled",
    "queries",
    "options",
    "cases",
    "message",
    "tags",
    "hasExtendedTitle",
    "type",
    "filters",
)


def cmd_export(args) -> None:
    """Export the writable API payload for translation into a rule module's native HCL."""
    rule = c.request("GET", f"{RULES}/{args.id}", expect=(200,))
    output = {key: rule[key] for key in WRITABLE_RULE_FIELDS if key in rule}
    text = json.dumps(output, indent=2) + "\n"

    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        print(f"wrote {path}")
    else:
        print(text, end="")


def cmd_logs(args) -> None:
    body = {
        "filter": {"query": args.query, "from": args.since, "to": "now"},
        "page": {"limit": args.limit},
        "sort": "-timestamp",
    }
    response = c.request("POST", "/api/v2/logs/events/search", json_body=body, expect=(200,))
    events = response.get("data", [])
    print(f"{len(events)} log(s) matching: {args.query}")
    for event in events:
        attributes = event.get("attributes", {})
        print(f"  {attributes.get('timestamp')}  {attributes.get('service')}")
        if args.full:
            c.print_json(attributes.get("attributes", {}))
    if not events:
        print(
            "\nNo matches. Either those events haven't happened, an attribute path is wrong,\n"
            "or those logs aren't reaching this org. Drop one term at a time to find out\n"
            "which — the term you removed last is the one at fault."
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("validate", help="schema-check a rule without creating it")
    p.add_argument("rule")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("test", help="test the rule against a mock log payload")
    p.add_argument("rule")
    p.add_argument("--payload", help="path to a JSON mock log event (default: generated)")
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("get", help="fetch a rule as JSON")
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("list", help="list rules")
    p.add_argument("--query", help="case-insensitive substring match on name or tags")
    p.add_argument("--limit", type=int, default=100)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("export", help="emit writable API JSON for an existing rule")
    p.add_argument("--id", required=True)
    p.add_argument("-o", "--output", help="write to this path instead of stdout")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("logs", help="search raw logs to check a query matches")
    p.add_argument("--query", required=True)
    p.add_argument("--since", default="now-24h", dest="since")
    p.add_argument("--limit", type=int, default=5)
    p.add_argument("--full", action="store_true", help="print full log attributes")
    p.set_defaults(func=cmd_logs)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
