"""The puller: on a host that is not the core host, keep that host's rule volume equal to what the
core host published. It asks; nothing connects in to it.

    pull.py [--url URL] [--install-dir /rules] [--interval 30] [--once]

    the address   --url, or AEGIS_RULES_URL: the core host's intake, on the private network
    the token     the file rules-token in the secrets folder (read-only: it fetches rules, nothing else)
    the key       the file rules-signing-key.pub in the secrets folder: the PUBLIC half of the key
                  the core host signs with

A manifest whose signature does not verify, or a file whose checksum is not the one the signed
manifest states, is refused whole: nothing is written and the rules in place stay. An intake that
cannot be reached is the same: the rules stay, and this says so each time it tries.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tune import bundle  # noqa: E402

SECRETS = Path(os.environ.get("AEGIS_SECRETS_DIR", "/run/aegisforge"))


def http_fetch(url: str, token: str, timeout: int = 20) -> bundle.Fetch:
    def fetch(path: str) -> bytes:
        request = urllib.request.Request(url.rstrip("/") + path, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(request, timeout=timeout) as answer:  # noqa: S310 - the operator's own address
            return answer.read()
    return fetch


def once(url: str, target: Path, log=print) -> str:
    """One try. Returns "installed", "unchanged", "refused" or "unreachable"; never raises."""
    try:
        token = (SECRETS / "rules-token").read_text().strip()
        public_key = (SECRETS / "rules-signing-key.pub").read_text()
    except OSError as error:
        log(f"rules: not pulling: {error.filename} is missing from the secrets folder; the rules in place stay")
        return "unreachable"
    try:
        result = bundle.pull(http_fetch(url, token), public_key, target)
    except bundle.Refused as error:
        log(f"rules: REFUSED, nothing written and the rules in place stay: {error}")
        return "refused"
    except (urllib.error.URLError, OSError, ValueError) as error:
        log(f"rules: could not fetch from {url} ({error}); the rules in place stay")
        return "unreachable"
    touched = len(result["changed"]) + len(result.get("removed", []))
    if touched:
        log(f"rules: version {result['version']} installed: {len(result['changed'])} files written, "
            f"{len(result.get('removed', []))} removed")
        return "installed"
    return "unchanged"


def report_refusal(url: str, reason: str) -> bool:
    """Tell the core host's intake that this host refused what it was offered, so a person hears.
    Best effort: the refusal already happened and already kept the rules in place."""
    try:
        token = (SECRETS / "rules-token").read_text().strip()
        body = json.dumps({"host": os.environ.get("AEGIS_HOST_NAME") or socket.gethostname(), "reason": reason}).encode()
        request = urllib.request.Request(url.rstrip("/") + "/v1/rules/refused", data=body, method="POST",
                                         headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=20):  # noqa: S310 - the operator's own address
            return True
    except (OSError, ValueError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=os.environ.get("AEGIS_RULES_URL", ""))
    parser.add_argument("--install-dir", default="/rules")
    parser.add_argument("--interval", type=int, default=int(os.environ.get("AEGIS_RULES_PULL_INTERVAL", "30")))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    if not args.url:
        parser.error("no address: pass --url or set AEGIS_RULES_URL to the core host's intake")
    last = ""
    while True:
        said: list[str] = []
        state = once(args.url, Path(args.install_dir), log=said.append)
        # Say a thing when it changes, not every interval; and tell the core host of a refusal, once.
        if said and (state != last or state == "installed"):
            print(said[0], flush=True)
            if state == "refused":
                report_refusal(args.url, said[0])
        last = state
        if args.once:
            return 0 if state in ("installed", "unchanged") else 1
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
