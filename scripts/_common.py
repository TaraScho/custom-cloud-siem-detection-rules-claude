"""Shared helpers for the detection-rule scripts.

Credential loading, Datadog site resolution, and a thin HTTP wrapper that surfaces
Datadog's structured validation errors instead of a bare status code.

Nothing here is cloud-specific. The only fixed strings are Datadog's own site hosts.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Datadog sites and their API hosts. DD_SITE holds the site, not the URL.
_SITES = {
    "datadoghq.com": "https://api.datadoghq.com",
    "us3.datadoghq.com": "https://api.us3.datadoghq.com",
    "us5.datadoghq.com": "https://api.us5.datadoghq.com",
    "datadoghq.eu": "https://api.datadoghq.eu",
    "ap1.datadoghq.com": "https://api.ap1.datadoghq.com",
    "ap2.datadoghq.com": "https://api.ap2.datadoghq.com",
    "ddog-gov.com": "https://api.ddog-gov.com",
}


def load_dotenv() -> None:
    """Load KEY=VALUE lines from the repo root .env, without overriding real env vars."""
    for parent in [Path.cwd(), *Path(__file__).resolve().parents]:
        candidate = parent / ".env"
        if candidate.is_file():
            for line in candidate.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
            return


def api_base() -> str:
    site = os.environ.get("DD_SITE", "datadoghq.com").strip()
    if site.startswith(("http://", "https://")):  # tolerate a full URL being set
        return site.rstrip("/")
    if site not in _SITES:
        die(
            f"Unknown DD_SITE {site!r}. Expected one of: {', '.join(sorted(_SITES))}\n"
            "Set DD_SITE to your Datadog site (not a URL)."
        )
    return _SITES[site]


def headers() -> dict[str, str]:
    api_key = os.environ.get("DD_API_KEY", "").strip()
    app_key = os.environ.get("DD_APP_KEY", "").strip()
    missing = [n for n, v in (("DD_API_KEY", api_key), ("DD_APP_KEY", app_key)) if not v]
    if missing:
        die(
            f"Missing {' and '.join(missing)} in the environment.\n"
            "Copy .env.example to .env and fill it in, or export the variables.\n"
            "The app key needs the security_monitoring_rules_read/_write and "
            "logs_read_data scopes."
        )
    return {
        "DD-API-KEY": api_key,
        "DD-APPLICATION-KEY": app_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def die(message: str, code: int = 1) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(code)


def format_dd_error(response: object) -> str:
    """Turn a Datadog error body into something actionable.

    Detection-rule endpoints return {"error": {"details": [{"target": ..., "message": ...}]}}
    for validation failures; other endpoints return {"errors": ["..."]}.
    """
    lines = [f"HTTP {response.status_code} from {response.request.url}"]
    try:
        body = response.json()
    except ValueError:
        lines.append(response.text.strip() or "(empty response body)")
        return "\n".join(lines)

    error = body.get("error")
    if isinstance(error, dict):
        lines.append(f"{error.get('code', 'Error')}: {error.get('message', '')}".strip())
        for detail in error.get("details") or []:
            target = detail.get("target")
            prefix = f"  - [{target}] " if target else "  - "
            lines.append(f"{prefix}{detail.get('message', '')}")
    elif body.get("errors"):
        lines.extend(f"  - {e}" for e in body["errors"])
    else:
        lines.append(json.dumps(body, indent=2))
    return "\n".join(lines)


def request(
    method: str,
    path: str,
    *,
    json_body: object | None = None,
    params: dict[str, object] | None = None,
    timeout: float = 60.0,
    expect: tuple[int, ...] = (200, 201, 202, 204),
) -> object:
    """Call the Datadog API. Exits with a readable message on an unexpected status."""
    import httpx

    load_dotenv()
    url = f"{api_base()}{path}"
    try:
        response = httpx.request(
            method, url, headers=headers(), json=json_body, params=params, timeout=timeout
        )
    except httpx.TimeoutException:
        die(f"timed out after {timeout}s calling {method} {url}")
    except httpx.HTTPError as exc:
        die(
            f"could not reach {url}: {exc}\n"
            "Check DD_SITE (it is a site like datadoghq.com, not a URL) and your network."
        )
    if response.status_code not in expect:
        die(format_dd_error(response))
    if not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        return response.text


def repo_root() -> Path:
    """The repo root, identified by the .claude directory."""
    for parent in Path(__file__).resolve().parents:
        if (parent / ".claude").is_dir():
            return parent
    return Path.cwd()


def print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=False))
