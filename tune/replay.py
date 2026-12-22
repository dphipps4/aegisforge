"""Replays: proofs that run a detector for real and watch what it does.

A lesson's samples are judged one line at a time. Two things cannot be judged that way, and a
consumer's folder can carry a REPLAY for each (in samples/*.json):

  CrowdSec   a burst: the same web-log line many times, through CrowdSec's own `cscli explain` with the
             hub's parsers, the rendered whitelists and the consumer's scenarios.
               {"replay": "crowdsec", "name": "a login burst overflows", "type": "nginx", "repeat": 25,
                "line": "203.0.113.50 - - [20/Dec/2026:10:00:00 +0000] \\"POST /login HTTP/1.1\\" 401 0 \\"-\\" \\"x\\"",
                "expect": {"overflow": "product/login-burst"}}        or  "expect": {"quiet": true}
                                                                      or  "expect": {"quiet": true, "whitelisted": true}

  Falco      an action: a command run in a container, with real Falco (modern eBPF) watching.
               {"replay": "falco", "name": "the export tool elsewhere alarms",
                "container": {"name": "billing", "image": "alpine:3.20"},
                "command": ["sh", "-c", "/usr/local/bin/ledger-export --all"],
                "expect": {"rule": "Ledger export tool outside its container"}}   or  "expect": {"quiet": true}

Both start the detector's pinned image through Docker, so they run where Docker is: a laptop, or the
consumer's pipeline (`prove DIR --docker`). The Falco replay also needs a privileged container and the
kernel's eBPF. Where they cannot run they say "could not run", which is never a pass.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable

from tune import prove

Runner = prove.Runner
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")


def check(item: dict, label: str) -> str | None:
    """None when a replay is well formed, otherwise a sentence naming it."""
    expect = item.get("expect")
    if not item.get("name") or not isinstance(expect, dict):
        return f"{label}: a replay needs a name and expect"
    if item["replay"] == "crowdsec":
        if not isinstance(item.get("line"), str) or not ({"overflow", "quiet"} & set(expect)):
            return f"{label}: a CrowdSec replay needs line, and expect with overflow (a scenario's name) or quiet"
        if not isinstance(item.get("repeat", 1), int) or not 1 <= item.get("repeat", 1) <= 5000:
            return f"{label}: repeat is a whole number from 1 to 5000"
        if not NAME.fullmatch(str(item.get("type", "nginx"))):
            return f"{label}: type is a log type's plain name, such as nginx"
        return None
    if item["replay"] == "falco":
        box = item.get("container")
        if (not isinstance(box, dict) or not NAME.fullmatch(str(box.get("name", ""))) or not box.get("image")
                or not isinstance(item.get("command"), list) or not item["command"]
                or not all(isinstance(part, str) for part in item["command"]) or not ({"rule", "quiet"} & set(expect))):
            return (f"{label}: a Falco replay needs container (a plain name and an image), command (a list of words), "
                    "and expect with rule (a rule's name) or quiet")
        return None
    return f"{label}: replay is crowdsec or falco"


def _docker(runner: Runner, *argv: str, timeout: int = 120) -> tuple[int, str]:
    code, out, err = runner(["docker", *argv], timeout)
    return code, (out or "") + (err or "")


# ---- CrowdSec ---------------------------------------------------------------------------------
def prove_crowdsec_explain(files: dict[str, str], replays: list[dict], runner: Runner, settings: dict | None = None,
                           sleep: Callable[[float], None] = time.sleep, wait: int = 240) -> dict:
    name = "crowdsec.explain"
    if not replays:
        return prove.result(name, True, "no CrowdSec replays to run")
    why = prove.docker_available(runner)
    if why:
        return prove.result(name, None, f"could not run: {why}")
    pin = prove.PINS["crowdsec"]
    collections = str(((settings or {}).get("crowdsec") or {}).get("collections") or "crowdsecurity/nginx")
    box = f"aegis-explain-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "replays").mkdir()
        mounts = ["-v", f"{root / 'replays'}:/replays:ro"]
        for number, (path, text) in enumerate(sorted(files.items())):
            for folder in ("crowdsec/parsers/s02-enrich/", "crowdsec/scenarios/"):
                if path.startswith(folder):
                    local = root / f"{number}.yaml"
                    local.write_text(text)
                    mounts += ["-v", f"{local}:/etc/{path}:ro"]
        for number, replay in enumerate(replays):
            lines = [replay["line"].replace("{n}", str(i)) for i in range(replay.get("repeat", 1))]
            (root / "replays" / f"{number}.log").write_text("\n".join(lines) + "\n")
        try:
            code, out = _docker(runner, "run", "-d", "--name", box, "-e", f"COLLECTIONS={collections}",
                                "-e", "CROWDSEC_BYPASS_DB_VOLUME_CHECK=true", "-e", "CROWDSEC_BYPASS_CONFIG_VOLUME_CHECK=true",
                                # A replay shares nothing and takes no blocklist: no central registration.
                                "-e", "DISABLE_ONLINE_API=true",
                                *mounts, pin["ref"], timeout=600)
            if code != 0:
                return prove.result(name, None, f"could not run: the pinned CrowdSec image did not start ({out.strip()[:200]})")
            first = collections.split()[0]
            deadline = time.monotonic() + wait
            while True:
                code, out = _docker(runner, "exec", box, "cscli", "collections", "list")
                if code == 0 and re.search(re.escape(first) + r".*enabled", out):
                    break
                if time.monotonic() >= deadline:
                    _, logs = _docker(runner, "logs", "--tail", "5", box)
                    return prove.result(name, None, f"could not run: the hub did not install {first} in {wait} seconds "
                                                    f"(it needs the network): {logs.strip()[-200:]}")
                sleep(2)
            problems = []
            for number, replay in enumerate(replays):
                code, out = _docker(runner, "exec", box, "cscli", "explain", "--file", f"/replays/{number}.log",
                                    "--type", str(replay.get("type", "nginx")), "-v", timeout=300)
                why = judge_explain(replay, out)
                if why:
                    problems.append(f"{replay['name']}: {why}")
        finally:
            _docker(runner, "rm", "-f", box)
    if problems:
        return prove.result(name, False, "; ".join(problems))
    return prove.result(name, True, f"{len(replays)} bursts replayed through cscli explain in {pin['ref'].split('@')[0]}: "
                                    "each overflowed the scenario it must, or stayed quiet")


def judge_explain(replay: dict, out: str) -> str | None:
    expect = replay["expect"]
    overflowed = "evt.Overflow" in out
    if expect.get("overflow"):
        if not overflowed or str(expect["overflow"]) not in out:
            return f"did not overflow {expect['overflow']}" + (" (another scenario overflowed)" if overflowed else "")
        return None
    if overflowed:
        scenario = re.search(r"Scenarios?\W+.*?([\w./-]+/[\w.-]+)", out)
        return "raised an overflow where it must stay quiet" + (f" ({scenario.group(1)})" if scenario else "")
    if expect.get("whitelisted") and "whitelisted" not in out.lower():
        return "stayed quiet, but no whitelist marked it: it is quiet by luck"
    return None


# ---- Falco ------------------------------------------------------------------------------------
def prove_falco_live(files: dict[str, str], replays: list[dict], runner: Runner,
                     sleep: Callable[[float], None] = time.sleep) -> dict:
    name = "falco.live"
    if not replays:
        return prove.result(name, True, "no Falco replays to run")
    why = prove.docker_available(runner)
    if why:
        return prove.result(name, None, f"could not run: {why}")
    pin = prove.PINS["falco"]
    falco = f"aegis-falco-live-{uuid.uuid4().hex[:8]}"
    started: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        rules = Path(tmp)
        for path, text in sorted(files.items()):
            if path.startswith("falco/"):
                (rules / Path(path).name).write_text(text)
        try:
            code, out = _docker(runner, "run", "-d", "--name", falco, "--privileged",
                                "-v", "/var/run/docker.sock:/host/var/run/docker.sock:ro", "-v", "/proc:/host/proc:ro",
                                "-v", "/etc:/host/etc:ro", "-v", f"{rules}:/etc/falco/rules.d:ro", pin["ref"],
                                "/usr/bin/falco", "-o", "engine.kind=modern_ebpf", "-o", "json_output=true",
                                "-o", "stdout_output.enabled=true", timeout=600)
            if code != 0:
                return prove.result(name, None, f"could not run: Falco's pinned image did not start ({out.strip()[:200]})")
            ready = False
            for _ in range(60):
                _, logs = _docker(runner, "logs", falco)
                if re.search(r"Opening 'syscall'|Enabled event sources", logs):
                    ready = True
                    break
                if re.search(r"LOAD_ERR|Error:|Runtime error", logs):
                    return prove.result(name, False, f"Falco refused the rules: {logs.strip()[-400:]}")
                sleep(1)
            if not ready:
                return prove.result(name, None, "could not run: Falco did not open its event source in 60 seconds "
                                                "(it needs a privileged container and the kernel's eBPF)")
            sleep(5)
            unrun = []
            for replay in replays:
                box = replay["container"]
                code, out = _docker(runner, "run", "--rm", "--name", box["name"], box["image"], *replay["command"], timeout=300)
                started.append(box["name"])
                if code == 125:      # Docker itself could not start it; any other code is the command's own
                    unrun.append(f"{replay['name']}: its container did not start ({out.strip()[-160:]})")
            sleep(8)
            _, logs = _docker(runner, "logs", falco)
        finally:
            _docker(runner, "rm", "-f", falco)
    if unrun:
        return prove.result(name, None, "could not run: " + "; ".join(unrun))
    events = []
    for line in logs.splitlines():
        if line.startswith("{"):
            try:
                event = json.loads(line)
            except ValueError:
                continue
            events.append((str(event.get("rule", "")), str((event.get("output_fields") or {}).get("container.name", ""))))
    problems = []
    for replay in replays:
        mine = [rule for rule, container in events if container == replay["container"]["name"]]
        expect = replay["expect"]
        if expect.get("rule"):
            if str(expect["rule"]) not in mine:
                problems.append(f"{replay['name']}: the rule \"{expect['rule']}\" did not fire"
                                + (f" ({', '.join(sorted(set(mine)))} did)" if mine else ""))
        elif mine:
            problems.append(f"{replay['name']}: raised {', '.join(sorted(set(mine)))} where it must stay quiet")
    if problems:
        return prove.result(name, False, "; ".join(problems))
    return prove.result(name, True, f"{len(replays)} actions run under real Falco in {pin['ref'].split('@')[0]}: "
                                    "each raised the rule it must, or stayed quiet")
