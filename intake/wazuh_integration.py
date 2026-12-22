#!/usr/bin/env python3
"""Wazuh integration: hand one alert to intake.

Wazuh's integration daemon runs this as `wazuh_integration.py <alert file> <api key> <hook url>` for alerts at
or above the level set in its configuration. Only argv[1] is read: the other two are never trusted, because
the address and the token come from files the installer rendered under /run/aegisforge.

The alert file path is checked before anything is opened:
  - it must match one fixed shape (the integration daemon's temporary alert file) in full;
  - it must not be a symlink;
  - it must be owned by root, because a non-root writer cannot have produced a genuine alert.

Fail-soft by design: delivery must never crash the integration daemon, so every problem is printed and the
exit status is always 0. The token is never printed.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from pathlib import Path

# The daemon hands over exactly one shape of path. A full match of this pattern is the only string ever
# opened. No "." appears before the final ".alert", so ".." cannot occur.
ALERT_PATH = re.compile(r"/(?:tmp/[\w-]+|var/ossec(?:/[\w-]+)+)\.alert")
URL_FILE = Path("/run/aegisforge/intake-url")
TOKEN_FILE = Path("/run/aegisforge/intake-token")
# In the one compose application intake is a service of the same project, so its name is its
# address. A file is needed only when intake lives somewhere else.
DEFAULT_URL = "http://intake:8480"
TIMEOUT_SECONDS = 10


def load_alert(argv_path: str, pattern: re.Pattern = ALERT_PATH, owner_uid: int | None = None) -> dict:
    """The alert the manager's integration daemon wrote. The file must be the daemon's own: owned by
    root, or by the user this runs as (the daemon runs integrations as itself, and in the manager's
    container that user is wazuh, not root). A file some other user left is refused."""
    owners = {0, os.geteuid()} if owner_uid is None else {owner_uid}
    match = pattern.fullmatch(argv_path)
    if not match:
        raise ValueError("alert path does not match the expected pattern")
    path = match.group(0)
    if os.path.islink(path):
        raise ValueError("alert path is a symlink")
    if os.lstat(path).st_uid not in owners:
        raise ValueError("alert file is not owned by the expected user")
    with open(path) as handle:
        return json.load(handle)


def post(alert: dict, url_file: Path = URL_FILE, token_file: Path = TOKEN_FILE) -> str:
    try:
        url = url_file.read_text().strip() or DEFAULT_URL
    except FileNotFoundError:
        url = DEFAULT_URL
    token = token_file.read_text().strip()
    if not token:
        raise ValueError("no intake token is installed")
    request = urllib.request.Request(
        url.rstrip("/") + "/v1/wazuh", data=json.dumps(alert).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 - address is installer-set
        return f"intake answered {response.status}"


def main(argv: list[str]) -> int:
    try:
        if len(argv) < 2:
            raise ValueError("usage: wazuh_integration.py <alert file>")
        print("aegis-wazuh-integration:", post(load_alert(argv[1])))
    except Exception as exc:  # noqa: BLE001 - delivery must never crash the integration daemon
        print(f"aegis-wazuh-integration: FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
