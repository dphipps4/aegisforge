#!/usr/bin/env python3
"""Better Stack uptime monitors, heartbeats and a status page, declared in a file and synced by API.

    python3 -m channels.monitors <config.json>            show the plan, change nothing
    python3 -m channels.monitors <config.json> --apply    create or update to match, idempotently

(run from the intake folder)

A monitor is a reviewed change to a file, not a click in a dashboard. Running it twice changes nothing the
second time. It never deletes a monitor on its own; a monitor is deleted only when its URL is listed under
"retired_urls".

The API token is read from the betterstack secret file (default /run/aegisforge/channels/betterstack, key
`token`), never from argv and never printed. A heartbeat's address is a secret too (whoever holds it can fake a
run): it is read from the create response and written only to the file named by --heartbeats-out (mode 0600),
as AEGIS_HEARTBEAT_<UNIT> lines for heartbeat.sh. It is never printed.

Why the numbers (defaults, changeable under "defaults"):
  check_frequency 300   five-minute checks: one-minute checks cause more trouble than they find
  request_timeout 15    a login that takes longer than this is down for a person
  confirmation_period 300  seconds of continued failure before an incident opens. Deploys restart the web
                        server for a few seconds, and in the source that caused 19 false incidents in two
                        days; five minutes is the outage that matters.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .base import _opener, read_secrets

UPTIME = "https://uptime.betterstack.com"
DEFAULTS = {"check_frequency": 300, "request_timeout": 15, "confirmation_period": 300}
HEARTBEAT_PREFIX = "aegisforge-"
P0 = ("call", "sms", "push")


def call(method: str, url: str, token: str, body: dict | None = None) -> dict:
    request = urllib.request.Request(
        url, method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with _opener.open(request, timeout=30) as response:  # noqa: S310 - the API address is fixed or installer-set
        return json.loads(response.read() or b"{}")


def list_all(url: str, token: str, caller=call) -> list[dict]:
    out = []
    while url:
        page = caller("GET", url, token)
        out += page.get("data", [])
        url = (page.get("pagination") or {}).get("next")
    return out


def header_value(value: str) -> str:
    """A header value, or "@file:<path>" to read it from a file so the declaration holds no secret."""
    if value.startswith("@file:"):
        return Path(value[6:]).read_text().strip()
    return value


def desired_monitor(spec: dict, defaults: dict) -> dict:
    d = {**DEFAULTS, **defaults}
    attrs = {"pronounceable_name": spec["name"], "url": spec["url"], "http_method": spec.get("method", "get"),
             "check_frequency": d["check_frequency"], "request_timeout": d["request_timeout"], "email": True,
             "confirmation_period": d["confirmation_period"],
             "monitor_type": "expected_status_code" if spec.get("expect") else "status"}
    if spec.get("expect"):
        attrs["expected_status_codes"] = spec["expect"]
    if spec.get("body"):
        attrs["request_body"] = spec["body"]
    headers = [{"name": n, "value": header_value(v)} for n, v in (spec.get("headers") or {}).items()]
    if spec.get("body"):
        headers.append({"name": "Content-Type", "value": "application/json"})
    attrs["request_headers"] = headers
    return attrs


def _identity(attrs: dict) -> tuple[str, str]:
    return attrs["url"], (attrs.get("http_method") or "get").lower()


def _diff(current: dict, want: dict) -> dict:
    diff = {k: v for k, v in want.items() if k != "request_headers" and current.get(k) != v}
    have = {h["name"]: h["value"] for h in current.get("request_headers") or []}
    wanted = {h["name"]: h["value"] for h in want["request_headers"]}
    if have != wanted:  # replace: destroy the old rows by id, add the wanted ones
        diff["request_headers"] = [{"id": h["id"], "_destroy": True} for h in current.get("request_headers") or []] \
            + want["request_headers"]
    return diff


def plan_monitors(existing: list[dict], specs: list[dict], defaults: dict) -> list[tuple[str, str | None, dict]]:
    """[(action, monitor_id, attrs)]: 'create', 'update' (only what differs) or 'ok'."""
    by_identity = {_identity(m["attributes"]): m for m in existing}
    out = []
    for spec in specs:
        want = desired_monitor(spec, defaults)
        have = by_identity.get(_identity(want))
        if have is None:
            out.append(("create", None, want))
            continue
        diff = _diff(have["attributes"], want)
        out.append(("update" if diff else "ok", have["id"], diff))
    return out


def heartbeat_key(unit: str) -> str:
    """aegisforge-intake-test.service -> AEGIS_HEARTBEAT_INTAKE_TEST (the same rule as heartbeat.sh)."""
    stem = unit.removesuffix(".service").removeprefix(HEARTBEAT_PREFIX)
    return "AEGIS_HEARTBEAT_" + stem.replace("-", "_").upper()


def desired_heartbeat(spec: dict) -> dict:
    return {"name": spec["name"], "period": spec["period"], "grace": spec["grace"], "email": True,
            **{k: bool(spec.get(k)) for k in P0}}


def plan_heartbeats(existing: list[dict], specs: list[dict]) -> list[tuple[str, str | None, dict]]:
    by_name = {h["attributes"].get("name"): h for h in existing}
    out = []
    for spec in specs:
        want = desired_heartbeat(spec)
        have = by_name.get(want["name"])
        if have is None:
            out.append(("create", None, want))
            continue
        diff = {k: v for k, v in want.items() if have["attributes"].get(k) != v}
        out.append(("update" if diff else "ok", have["id"], diff))
    return out


def store_heartbeat_url(path: Path, key: str, url: str) -> str:
    """Put KEY=url into an env file (mode 0600), keeping the other lines. 'ok' when already there."""
    lines = path.read_text().splitlines() if path.is_file() else []
    if f"{key}={url}" in lines:
        return "ok"
    lines = [line for line in lines if not line.startswith(f"{key}=")] + [f"{key}={url}"]
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    return "stored"


def sync_monitors(token: str, config: dict, apply: bool, caller=call, probe=None, out=print) -> None:
    base = f"{config.get('uptime_url', UPTIME)}/api/v2/monitors"
    specs = config.get("monitors", [])
    defaults = config.get("defaults", {})
    for spec, (action, monitor_id, attrs) in zip(specs, plan_monitors(list_all(f"{base}?per_page=50", token, caller),
                                                                      specs, defaults)):
        changed = sorted(attrs) if action == "update" else []
        out(f"{action:6} {spec['name']}" + (f"  ({', '.join(changed)})" if changed else ""))
        if apply and action == "create":
            # A URL that is not live yet (a 404 before its code deploys) is created paused and unpaused later.
            attrs["paused"] = bool(probe) and not probe(attrs)
            caller("POST", base, token, attrs)
        elif apply and action == "update":
            caller("PATCH", f"{base}/{monitor_id}", token, attrs)
    retired = set(config.get("retired_urls", []))
    for m in list_all(f"{base}?per_page=50", token, caller):
        if m["attributes"]["url"] in retired:
            out(f"delete {m['attributes'].get('pronounceable_name') or m['attributes']['url']}  (retired)")
            if apply:
                caller("DELETE", f"{base}/{m['id']}", token)


def sync_heartbeats(token: str, config: dict, apply: bool, heartbeats_out: Path, caller=call, out=print) -> bool:
    """False if any call failed. The quota is the plan's; a refusal is printed and the rest carry on."""
    base = f"{config.get('uptime_url', UPTIME)}/api/v2/heartbeats"
    specs = config.get("heartbeats", [])
    existing = list_all(f"{base}?per_page=50", token, caller)
    by_id = {h["id"]: h for h in existing}
    ok = True
    for spec, (action, hid, attrs) in zip(specs, plan_heartbeats(existing, specs)):
        out(f"heartbeat {action:6} {spec['name']}" + (f"  ({', '.join(sorted(attrs))})" if action == "update" else ""))
        if not apply:
            continue
        try:
            if action == "create":
                url = caller("POST", base, token, attrs)["data"]["attributes"]["url"]
            else:
                if action == "update":
                    caller("PATCH", f"{base}/{hid}", token, attrs)
                url = by_id[hid]["attributes"]["url"]
        except urllib.error.HTTPError as exc:
            out(f"          FAILED: HTTP {exc.code} {exc.read().decode(errors='replace')[:300]}")
            ok = False
            continue
        key = heartbeat_key(spec["unit"])
        result = store_heartbeat_url(heartbeats_out, key, url)
        out(f"          {key} {'already in' if result == 'ok' else 'stored in'} {heartbeats_out}")
    return ok


def sync_status_page(token: str, config: dict, apply: bool, caller=call, out=print) -> None:
    page_cfg = config.get("status_page")
    if not page_cfg:
        return
    root = f"{config.get('uptime_url', UPTIME)}/api/v2/status-pages"
    page = next((p for p in caller("GET", root, token).get("data", [])
                 if p["attributes"].get("custom_domain") == page_cfg["domain"]), None)
    if page is None:
        out(f"status page {page_cfg['domain']}: not found, skipped (create it in Better Stack first)")
        return
    base = f"{root}/{page['id']}"
    diff = {k: v for k, v in (page_cfg.get("settings") or {}).items() if page["attributes"].get(k) != v}
    out(f"page settings {'update ' + ', '.join(sorted(diff)) if diff else 'ok'}")
    if apply and diff:
        caller("PATCH", base, token, diff)
    have = {s["attributes"]["name"]: s for s in caller("GET", f"{base}/sections", token).get("data", [])}
    section_ids = {}
    for position, section in enumerate(page_cfg.get("sections", [])):
        found = have.get(section["name"])
        if found is None:
            out(f"page section create {section['name']}")
            found = caller("POST", f"{base}/sections", token, {"name": section["name"], "position": position})["data"] \
                if apply else {"id": "0", "attributes": {"position": position}}
        elif found["attributes"].get("position") != position:
            out(f"page section move {section['name']}")
            if apply:
                caller("PATCH", f"{base}/sections/{found['id']}", token, {"position": position})
        section_ids[section["name"]] = found["id"]
    monitors = {m["attributes"]["url"]: m["id"] for m in list_all(
        f"{config.get('uptime_url', UPTIME)}/api/v2/monitors?per_page=50", token, caller)}
    resources = {str(r["attributes"].get("resource_id")): r for r in caller("GET", f"{base}/resources", token).get("data", [])
                 if r["attributes"].get("resource_type") == "Monitor"}
    for section in page_cfg.get("sections", []):
        for position, row in enumerate(section.get("resources", [])):
            monitor_id = monitors.get(row["url"])
            if monitor_id is None:
                out(f"page missing {row['public_name']} (no monitor for its URL)")
                continue
            want = {"resource_id": int(monitor_id), "resource_type": "Monitor", "public_name": row["public_name"],
                    "explanation": row.get("explanation", ""), "status_page_section_id": int(section_ids[section["name"]]),
                    "widget_type": "history", "position": position}
            have_r = resources.get(str(monitor_id))
            changed = want if have_r is None else {k: v for k, v in want.items() if have_r["attributes"].get(k) != v}
            action = "create" if have_r is None else ("update" if changed else "ok")
            out(f"page {action:6} {row['public_name']}")
            if apply and action == "create":
                caller("POST", f"{base}/resources", token, want)
            elif apply and action == "update":
                caller("PATCH", f"{base}/resources/{have_r['id']}", token, changed)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sync Better Stack monitors and heartbeats from a file.")
    ap.add_argument("config", type=Path)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--secret-file", type=Path, default=Path("/run/aegisforge/channels/betterstack"))
    ap.add_argument("--heartbeats-out", type=Path, default=Path("heartbeats.env"))
    args = ap.parse_args(argv)
    token = read_secrets(args.secret_file).get("token", "")
    if not token:
        print(f"no token in {args.secret_file}", file=sys.stderr)
        return 2
    config = json.loads(args.config.read_text())
    sync_monitors(token, config, args.apply)
    sync_status_page(token, config, args.apply)
    return 0 if sync_heartbeats(token, config, args.apply, args.heartbeats_out) else 1


if __name__ == "__main__":
    sys.exit(main())
