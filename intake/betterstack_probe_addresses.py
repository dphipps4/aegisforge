#!/usr/bin/env python3
"""Keep the list of Better Stack's probe addresses fresh, as a managed address list for CrowdSec.

Better Stack's uptime checks come from a published set of addresses (https://uptime.betterstack.com/ips.txt).
A pasted copy goes stale, and a probe that is banned looks like an outage. This daily job fetches the
published list and writes it, one address per line, to the file named `betterstack-probes` in the managed
address-list folder, which the tuning script installs as a CrowdSec trust list.

  - Only valid IPv4 or IPv6 addresses are kept; anything else in the download is ignored.
  - The file is rewritten only when the content differs, so its time stamp means "the list changed".
  - An empty or unreachable download never empties the list: the old file stays and the job exits 1.

Exit 0: written or unchanged. Exit 1: the fetch failed or held no address.
"""
from __future__ import annotations

import ipaddress
import os
import sys
import urllib.request
from pathlib import Path

URL = "https://uptime.betterstack.com/ips.txt"
DEFAULT_DIR = Path("/var/lib/aegisforge/address-lists")
NAME = "betterstack-probes"
MAX_BYTES = 1_000_000
TIMEOUT_SECONDS = 20


def fetch(url: str = URL) -> str:
    if not url.startswith("https://"):
        raise ValueError("the probe list must come over https")
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 - https checked above
        return response.read(MAX_BYTES).decode("utf-8", "replace")


def parse(text: str) -> list[str]:
    """The valid addresses, normalized, de-duplicated, in a stable order."""
    found = set()
    for line in text.splitlines():
        token = line.split("#")[0].strip()
        if not token:
            continue
        try:
            found.add(ipaddress.ip_address(token))
        except ValueError:
            continue
    return [str(a) for a in sorted(found, key=lambda a: (a.version, int(a)))]


def update(directory: Path, fetch_fn=fetch) -> str:
    """Returns 'written', 'unchanged'. Raises ValueError when the download holds no address."""
    addresses = parse(fetch_fn())
    if not addresses:
        raise ValueError("the download held no valid address; the existing list is kept")
    content = "\n".join(addresses) + "\n"
    target = directory / NAME
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise OSError(f"{target} is not a regular file")
    if target.is_file() and target.read_text() == content:
        return "unchanged"
    directory.mkdir(parents=True, exist_ok=True)
    tmp = directory / (NAME + ".tmp")
    tmp.write_text(content)
    os.chmod(tmp, 0o644)  # CrowdSec's own user reads it
    os.replace(tmp, target)
    return "written"


def main(argv: list[str]) -> int:
    directory = Path(argv[1]) if len(argv) > 1 else DEFAULT_DIR
    try:
        print(f"betterstack-probes: {update(directory)}")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"betterstack-probes: FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
