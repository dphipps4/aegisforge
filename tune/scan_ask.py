"""Have the scanner read each file the tuning run is about to install. It reports; it never blocks.

A replay proves a rule file loads and fires. It does not read the file for something it should not
hold: a command in a description, a line that switches a detector off. The scanner does, when there is
one: the `scan` profile, named to this script by AEGIS_SCAN_URL (http://scan:8490 in the compose file).

Whatever it says, the install goes on, and the run's checks carry what was found, or that a file was
not read and why. "Not read" is never written as "clean".
"""
from __future__ import annotations

import json
import urllib.request
from typing import Callable

Post = Callable[[str, dict, float], dict]
KINDS = {".yaml": "yaml", ".yml": "yaml", ".xml": "xml", ".json": "json", ".sh": "shell", ".py": "python"}


def http_post(url: str, body: dict, timeout: float) -> dict:
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def kind_of(name: str) -> str | None:
    return next((kind for ending, kind in KINDS.items() if name.endswith(ending)), None)


def check(files: dict[str, str], url: str | None, post: Post = http_post, timeout: float = 70) -> dict:
    """One entry for the run's checks. `ok` is always True: a finding is shown to a person, never a refusal."""
    base = {"name": "scan", "ok": True, "findings": [], "not_read": []}
    if not url:
        return {**base, "result": "not read", "detail": "No scanner is set (AEGIS_SCAN_URL is empty), so the files were not read for what they hold."}
    read, silent = 0, ""
    for name in sorted(files):
        kind = kind_of(name)
        if kind is None:
            base["not_read"].append({"file": name, "why": "not a kind the scanner reads"})
            continue
        try:
            answer = post(url.rstrip("/") + "/scan", {"source": files[name], "kind": kind}, timeout)
            note, findings = str(answer.get("note") or ""), list(answer.get("findings") or [])
        except Exception as error:  # noqa: BLE001 - the scanner is optional and off the critical path
            silent = f"the scanner did not answer ({type(error).__name__})"
            base["not_read"] += [{"file": n, "why": silent} for n in sorted(files) if n >= name and kind_of(n)]
            break       # one that does not answer is not asked again for every file
        if note:
            base["not_read"].append({"file": name, "why": note.removeprefix("not read: ")})
            continue
        read += 1
        base["findings"] += [{"file": name, "rule": str(f.get("rule", "")), "line": int(f.get("line", 0) or 0),
                              "severity": str(f.get("severity", "warning")), "message": str(f.get("message", ""))[:200]}
                             for f in findings if isinstance(f, dict)]
    found, unread = base["findings"], base["not_read"]
    parts = [f"{read} of {len(files)} files read by the scanner"]
    if found:
        parts.append("it found: " + "; ".join(f"{f['file']}:{f['line']} {f['rule']}" for f in found[:12])
                     + (f"; and {len(found) - 12} more" if len(found) > 12 else ""))
    if silent:
        parts.append(f"NOT READ: {len(unread)} files, because {silent}")
    elif unread:
        parts.append("NOT READ: " + "; ".join(f"{n['file']} ({n['why']})" for n in unread[:6])
                     + (f"; and {len(unread) - 6} more" if len(unread) > 6 else ""))
    if found:
        parts.append("The install is not stopped by this: look at each line.")
    result = "findings" if found else ("not read" if unread and not read else ("partly read" if unread else "passed"))
    return {**base, "result": result, "detail": ". ".join(parts) + ("" if parts[-1].endswith(".") else ".")}
