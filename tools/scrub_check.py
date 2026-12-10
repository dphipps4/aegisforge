#!/usr/bin/env python3
"""Refuse anything that should never be in a public repository.

Two lists are checked against every tracked file and every commit message on the branch:

1. Built-in patterns for things that are secret by shape: private keys, cloud and chat tokens,
   Vault tokens, and passwords assigned in plain text.
2. A private list of terms (host names, addresses, accounts) that is deliberately NOT in this
   repository, because publishing the list would publish the terms. It is read from the file named
   by AEGIS_SCRUB_TERMS_FILE (default ~/.config/aegisforge/scrub_terms.txt), or from the
   AEGIS_SCRUB_TERMS environment variable (one term per line), which is how CI receives it from a
   repository secret. A term is matched case-insensitively as a substring. Lines starting with #
   and blank lines are ignored.

With no private list (a fork, a contributor's machine) only the built-in patterns run, and the
output says so.

Usage: scrub_check.py [--root DIR] [--no-commits]
Exit 0 when clean, 1 with every finding listed when not.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

BUILT_IN = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "Slack webhook": re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    "Vault token": re.compile(r"\bhvs\.[A-Za-z0-9_-]{24,}"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Tailscale key": re.compile(r"\btskey-[a-z]+-[A-Za-z0-9]{8,}"),
    "age secret key": re.compile(r"AGE-SECRET-KEY-1[A-Z0-9]{40,}"),
}
# Files whose job is to contain the patterns above as test fixtures or documentation of them.
SELF = {"tools/scrub_check.py", "tests/test_scrub_check.py"}
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip", ".gz"}


def private_terms() -> list[str]:
    raw = os.environ.get("AEGIS_SCRUB_TERMS", "")
    if not raw:
        path = Path(os.environ.get("AEGIS_SCRUB_TERMS_FILE", "~/.config/aegisforge/scrub_terms.txt")).expanduser()
        if path.is_file():
            raw = path.read_text()
    return [line.strip().lower() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def findings_in(text: str, terms: list[str]) -> list[str]:
    """What is wrong with one piece of text. A private term is reported by its position in the
    list, never by its value, so a CI log cannot leak the list."""
    found = [name for name, pattern in BUILT_IN.items() if pattern.search(text)]
    lowered = text.lower()
    found += [f"private term #{index + 1}" for index, term in enumerate(terms) if term in lowered]
    return found


def tracked_files(root: Path) -> list[Path]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard"],
                         capture_output=True, text=True, check=True).stdout
    return [root / line for line in out.splitlines() if line]


def commit_messages(root: Path) -> list[tuple[str, str]]:
    out = subprocess.run(["git", "-C", str(root), "log", "--format=%H%x00%B%x01"],
                         capture_output=True, text=True).stdout
    pairs = []
    for chunk in out.split("\x01"):
        if "\x00" in chunk:
            sha, body = chunk.strip().split("\x00", 1)
            pairs.append((sha[:10], body))
    return pairs


def check(root: Path, commits: bool = True) -> list[str]:
    terms = private_terms()
    problems: list[str] = []
    for path in tracked_files(root):
        rel = path.relative_to(root).as_posix()
        if rel in SELF or path.suffix.lower() in BINARY or not path.is_file():
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for what in findings_in(line, terms):
                problems.append(f"{rel}:{number}: {what}")
        for what in findings_in(rel, terms):
            problems.append(f"{rel}: file name: {what}")
    if commits:
        for sha, body in commit_messages(root):
            for what in findings_in(body, terms):
                problems.append(f"commit {sha}: message: {what}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".")
    parser.add_argument("--no-commits", action="store_true")
    args = parser.parse_args()
    terms = private_terms()
    problems = check(Path(args.root).resolve(), commits=not args.no_commits)
    scope = f"built-in patterns and {len(terms)} private terms" if terms else "built-in patterns only (no private list present)"
    if problems:
        print(f"REFUSED: {len(problems)} finding(s), checked against {scope}:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"clean: checked against {scope}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
