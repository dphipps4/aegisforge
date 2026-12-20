"""aegis scan PATH: have the sealed scanner read a script, or every script in a folder.

    aegis scan PATH [--json]

The scanner is the `scan` profile's container. It publishes no port and its network has no route out,
so it is asked through Docker: each file's text goes in on standard input and the answer comes back.
The file never leaves this host, and the scanner writes nothing down but counts.

It reads shell, Python, YAML, XML, JSON, JavaScript and TypeScript, told apart by the file's ending or its
first line. Any other file is passed over and counted, never called clean.

    AEGIS_SCAN_CONTAINER   the scanner's container   (aegis-scan)

Exit codes, three outcomes and not two: 0 every file was read and nothing was found; 1 something was
found; 2 a file could not be read (the scanner is not running, or did not answer), which is never
"clean". It reads; it changes nothing; a finding is a line for a person to look at.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable

Runner = Callable[[list[str], str, int], tuple[int, str]]
ENDINGS = {".sh": "shell", ".bash": "shell", ".py": "python", ".yaml": "yaml", ".yml": "yaml", ".xml": "xml", ".json": "json",
           ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript"}
SKIPPED_FOLDERS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".terraform"}
BIGGEST = 512 * 1024
START = "docker compose --profile scan up -d scan"


def subprocess_runner(argv: list[str], text: str, timeout: int) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=timeout)
        return done.returncode, done.stdout or ""
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 127, ""


def kind_of(path: Path, first_line: str = "") -> str | None:
    if path.suffix.lower() in ENDINGS:
        return ENDINGS[path.suffix.lower()]
    if first_line.startswith("#!"):
        words = first_line[2:].replace("/", " ").split()
        if any(w in ("sh", "bash", "dash", "zsh", "ksh") for w in words):
            return "shell"
        if any(w.startswith("python") for w in words):
            return "python"
        if any(w in ("node", "nodejs") for w in words):
            return "javascript"
    return None


def files_under(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    out: list[Path] = []
    for folder, names, files in os.walk(path):
        names[:] = sorted(n for n in names if n not in SKIPPED_FOLDERS)
        out += [Path(folder) / f for f in sorted(files)]
    return out


def running(container: str, run: Runner) -> bool:
    code, out = run(["docker", "inspect", "-f", "{{.State.Running}}", container], "", 20)
    return code == 0 and out.strip() == "true"


def ask(container: str, kind: str, text: str, run: Runner) -> dict:
    code, out = run(["docker", "exec", "-i", container, "python", "/opt/aegisforge/scan/server.py", "ask", kind], text, 200)
    try:
        answer = json.loads(out.strip().splitlines()[-1])
        if isinstance(answer, dict) and isinstance(answer.get("findings"), list):
            return answer
    except (ValueError, IndexError):
        pass
    return {"findings": [], "note": f"not read: the scanner did not answer (exit {code})"}


def scan_path(path: Path, container: str, run: Runner = subprocess_runner) -> dict:
    """{"read": [...], "not_read": [{file, why}], "passed_over": n, "findings": [{file, line, rule, severity, message}], "rules", "refused"}"""
    out: dict = {"read": [], "not_read": [], "passed_over": 0, "findings": [], "rules": "", "refused": []}
    for file in files_under(path):
        try:
            if file.is_symlink() or not file.is_file():
                continue
            raw = file.read_bytes()
        except OSError as error:
            out["not_read"].append({"file": str(file), "why": f"cannot be opened: {error.strerror}"})
            continue
        if b"\0" in raw[:4096]:
            out["passed_over"] += 1
            continue
        text = raw.decode("utf-8", "replace")
        kind = kind_of(file, text.split("\n", 1)[0])
        if kind is None:
            out["passed_over"] += 1
            continue
        if len(raw) > BIGGEST:
            out["not_read"].append({"file": str(file), "why": f"larger than the scanner reads ({BIGGEST} bytes)"})
            continue
        answer = ask(container, kind, text, run)
        if answer.get("note"):
            out["not_read"].append({"file": str(file), "why": str(answer["note"]).removeprefix("not read: ")})
            continue
        out["read"].append(str(file))
        out["rules"] = answer.get("rules") or out["rules"]
        out["refused"] = answer.get("refused") or out["refused"]
        out["findings"] += [{"file": str(file), **f} for f in answer["findings"]]
    return out


def exit_code(result: dict) -> int:
    if result["findings"]:
        return 1
    if result["not_read"] or not result["read"]:
        return 2
    return 0


def say(result: dict, path: Path) -> list[str]:
    lines = [f"{f['file']}:{f['line']}  {f['rule']} ({f['severity']}): {f['message']}" for f in result["findings"]]
    lines += [f"{n['file']}: NOT READ: {n['why']}" for n in result["not_read"]]
    for name in result["refused"]:
        lines.append(f"rules/scan/{name}: the engine could not load this rule file of yours, so it was left out")
    read, found, unread = len(result["read"]), len(result["findings"]), len(result["not_read"])
    tail = f"{read} file{'s' if read != 1 else ''} read"
    if result["passed_over"]:
        tail += f", {result['passed_over']} passed over (not a kind the scanner reads)"
    if unread:
        tail += f", {unread} NOT READ"
    if found:
        lines.append(f"FOUND {found}: {tail}. A finding is a line for a person to look at; nothing was changed or blocked.")
    elif unread or not read:
        lines.append(f"NOT CLEAN, NOT READ: {tail}." if read or unread else f"Nothing under {path} is a kind the scanner reads. That is not \"clean\".")
    else:
        lines.append(f"Nothing found: {tail}, rules {result['rules'][:12]}.")
    return lines


def main(argv: list[str] | None = None, run: Runner = subprocess_runner, out=print) -> int:
    parser = argparse.ArgumentParser(prog="aegis scan", description="Have the sealed scanner read a script or a folder of scripts.")
    parser.add_argument("path")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    path, container = Path(args.path), os.environ.get("AEGIS_SCAN_CONTAINER", "aegis-scan")
    if not path.exists():
        out(f"aegis scan: {path} does not exist")
        return 2
    if not running(container, run):
        out(f"NOT READ: the scanner ({container}) is not running, so nothing was read. Start it with: {START}")
        return 2
    result = scan_path(path, container, run)
    if args.json:
        out(json.dumps(result, indent=2))
    else:
        for line in say(result, path):
            out(line)
    return exit_code(result)


if __name__ == "__main__":
    sys.exit(main())
