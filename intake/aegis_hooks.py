"""The consumer's own hooks: what AegisForge calls when the response ladder trips and when it releases.

This is how a product does its own part of a containment (end its sessions, revoke its tokens) without
AegisForge knowing anything about the product. The consumer lists web addresses in hooks.yaml, in
their own folder (mounted read-only at /config):

    trip:
      - name: revoke-sessions
        url: https://product.example.com/internal/security/revoke-sessions
        secret_file: /run/aegisforge/hook-secret      # the signing secret, a file, never in the folder
        timeout: 10
    release:
      - ...

When the ladder tells intake of a trip (or a release, by a person or by the timer), intake POSTs to
each address for that event:

    X-Aegis-Event: trip
    X-Aegis-Timestamp: 1797700000
    X-Aegis-Signature: sha256=<hex of HMAC-SHA256(secret, "<timestamp>." + body)>
    {"event": "trip", "hook": "revoke-sessions", "server": "data", "at": "2026-12-20T07:00:00+00:00"}

The receiver recomputes the signature over the timestamp, a full stop and the exact body, compares in
constant time, and refuses a timestamp more than five minutes old. A hook that fails or does not
answer never delays or undoes the containment: it is said on every channel, by name.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

EVENTS = {"trip": "trip", "release": "release", "auto_release": "release"}
MAX_TIMEOUT = 30


def load(folder: Path) -> tuple[dict[str, list[dict]], list[str]]:
    """The hooks in a folder's hooks.yaml, and everything wrong with the file. A hook with a fault is left out."""
    path = Path(folder) / "hooks.yaml"
    hooks: dict[str, list[dict]] = {"trip": [], "release": []}
    if not path.is_file():
        return hooks, []
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as error:
        return hooks, [f"hooks.yaml cannot be read: {str(error).splitlines()[0][:160]}"]
    if not isinstance(data, dict) or set(data) - set(hooks):
        return hooks, ["hooks.yaml holds only the lists trip and release"]
    problems = []
    for event in hooks:
        for number, hook in enumerate(data.get(event) or [], 1):
            label = f"hooks.yaml, {event} {number}"
            if (not isinstance(hook, dict) or set(hook) - {"name", "url", "secret_file", "timeout"} or not hook.get("name")
                    or not str(hook.get("url", "")).startswith(("https://", "http://"))
                    or not str(hook.get("secret_file", "")).startswith("/")):
                problems.append(f"{label}: needs a name, an http or https url and secret_file, and nothing else but timeout")
                continue
            try:
                seconds = max(1, min(MAX_TIMEOUT, int(hook.get("timeout") or 10)))
            except (TypeError, ValueError):
                seconds = 10
            hooks[event].append({"name": str(hook["name"]), "url": str(hook["url"]),
                                 "secret_file": str(hook["secret_file"]), "timeout": seconds})
    return hooks, problems


def sign(secret: bytes, timestamp: int, body: bytes) -> str:
    return "sha256=" + hmac.new(secret, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def call(hook: dict, event: str, server: str, now: float | None = None, opener=urllib.request.urlopen) -> str:
    """Call one hook. Returns "ok", or a short sentence saying how it failed. Never raises."""
    try:
        secret = Path(hook["secret_file"]).read_bytes().strip()
    except OSError:
        return "failed: its secret file cannot be read"
    if not secret:
        return "failed: its secret file is empty"
    stamp = int(now if now is not None else time.time())
    body = json.dumps({"event": event, "hook": hook["name"], "server": server,
                       "at": dt.datetime.fromtimestamp(stamp, dt.timezone.utc).isoformat()}).encode()
    request = urllib.request.Request(hook["url"], data=body, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "aegisforge-intake", "X-Aegis-Event": event,
        "X-Aegis-Timestamp": str(stamp), "X-Aegis-Signature": sign(secret, stamp, body)})
    try:
        with opener(request, timeout=hook["timeout"]) as answer:
            status = getattr(answer, "status", 200)
            return "ok" if 200 <= status < 300 else f"failed: it answered {status}"
    except urllib.error.HTTPError as error:
        return f"failed: it answered {error.code}"
    except Exception as error:  # noqa: BLE001 - a hook must never break the caller
        return f"failed: {type(error).__name__}"


def run(folder: Path, ladder_event: str, server: str, opener=urllib.request.urlopen) -> dict[str, str]:
    """Call every hook for a ladder event, in the file's order. Returns {name: "ok" | "failed: ..."}; a
    fault in the file itself is the entry "hooks.yaml"."""
    event = EVENTS.get(ladder_event)
    if event is None:
        return {}
    hooks, problems = load(folder)
    results = {hook["name"]: call(hook, event, server, opener=opener) for hook in hooks[event]}
    if problems:
        results["hooks.yaml"] = "failed: " + "; ".join(problems)
    return results
