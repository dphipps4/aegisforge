"""What a person runs to see that the detection works: report, trace, drill attack, index.

    aegis report [--days N]     what was seen, what was stopped and who was told, in plain sentences
    aegis trace [MARKER]        one harmless canary file, followed from the detector to a person
    aegis drill attack          three harmless probes; every detector must answer, or it fails loudly
    aegis index up | down       the search index and its dashboard, up only while someone looks

Each runs on a host where Docker runs the AegisForge containers, and reads them through Docker. Nothing
here names a host: every name is a setting with a default.

    AEGIS_MANAGER_CONTAINER   aegis-wazuh-manager      AEGIS_FALCO_CONTAINER      aegis-falco
    AEGIS_CROWDSEC_CONTAINER  aegis-crowdsec           AEGIS_CROWDSEC_AGENT_CONTAINER  aegis-crowdsec-agent
    AEGIS_INTAKE_CONTAINER    aegis-intake
    AEGIS_AGENT_CONTAINER     aegis-wazuh-agent
    AEGIS_WATCHED_ETC         the settings folder the Wazuh agent watches, as this host sees it
    AEGIS_WEB_LOGS            the web-log folder CrowdSec reads, as this host sees it, or a Docker volume's full name
    Both are found by themselves when unset: they are read from what the running agent containers
    mount. With no agent running here, the watched folder is /etc and the web probe is skipped.
    AEGIS_FALCO_EVENTS        the file Falco writes its events to, inside its container           (/var/log/aegisforge/falco.json)
    AEGIS_DRILL_WAIT          seconds a detector has to answer                                    (300)
    AEGIS_COMPOSE             the compose command of this host's AegisForge                      (docker compose)

Exit codes, three outcomes and not two: 0 every detector answered; 1 a detector was given something to see
and stayed silent; 2 a probe could not be run, which proves nothing and is never a pass.

report reads and changes nothing. trace and drill attack leave nothing behind: the canary file is
removed, the probe's ban is lifted, and the addresses they use are ones reserved for documentation.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

Runner = Callable[[list[str], int], tuple[int, str]]
MARKER = re.compile(r"[A-Za-z0-9._-]{1,60}")
TRACE_RULE = "100901"          # the starter lesson detection-trace-canary
PROBE_ADDRESS = "203.0.113.213"  # reserved for documentation (TEST-NET-3): nobody's real address
ANSWERED, SILENT, BLOCKED = "answered", "SILENT", "could not run"


def subprocess_runner(argv: list[str], timeout: int) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return done.returncode, (done.stdout or "") + (done.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout} seconds"
    except OSError as error:
        return 127, str(error)


class Stack:
    """The containers, by setting, and the few things asked of them."""

    def __init__(self, env=os.environ, run: Runner = subprocess_runner, sleep=time.sleep, clock=time.time, out=print):
        self.env, self.run, self.sleep, self.clock, self.out = env, run, sleep, clock, out
        get = env.get
        self.manager = get("AEGIS_MANAGER_CONTAINER", "aegis-wazuh-manager")
        self.falco = get("AEGIS_FALCO_CONTAINER", "aegis-falco")
        self.crowdsec = get("AEGIS_CROWDSEC_CONTAINER", "aegis-crowdsec")
        self.crowdsec_agent = get("AEGIS_CROWDSEC_AGENT_CONTAINER", "aegis-crowdsec-agent")
        self.intake = get("AEGIS_INTAKE_CONTAINER", "aegis-intake")
        self.agent = get("AEGIS_AGENT_CONTAINER", "aegis-wazuh-agent")
        self._watched, self._web_logs = get("AEGIS_WATCHED_ETC", ""), get("AEGIS_WEB_LOGS", "")
        self.falco_events = get("AEGIS_FALCO_EVENTS", "/var/log/aegisforge/falco.json")
        try:
            self.wait = max(1, int(get("AEGIS_DRILL_WAIT", "300")))
        except ValueError:
            self.wait = 300

    def docker(self, *argv: str, timeout: int = 60) -> tuple[int, str]:
        return self.run(["docker", *argv], timeout)

    def mounted_at(self, container: str, inside: str) -> str:
        """What `container` mounts at `inside`, as this host names it: a volume's name or a folder's
        path. Empty when the container is not here or mounts nothing there."""
        code, out = self.docker("inspect", "--format", "{{json .Mounts}}", container)
        try:
            mounts = json.loads(out.strip().splitlines()[-1]) if code == 0 else []
        except (ValueError, IndexError):
            return ""
        for mount in mounts if isinstance(mounts, list) else []:
            if isinstance(mount, dict) and mount.get("Destination") == inside:
                if mount.get("Type") == "volume":
                    return str(mount.get("Name") or "")
                # Docker Desktop reports a folder of the Mac under /host_mnt; this host knows it without.
                return str(mount.get("Source") or "").removeprefix("/host_mnt")
        return ""

    @property
    def watched(self) -> Path:
        if not self._watched:
            self._watched = self.mounted_at(self.agent, "/host/etc") or "/etc"
        return Path(self._watched)

    @property
    def web_logs(self) -> str:
        if not self._web_logs:
            self._web_logs = self.mounted_at(self.crowdsec_agent, "/logs/web")
        return self._web_logs

    def running(self, name: str) -> bool:
        code, out = self.docker("inspect", "--format", "{{.State.Running}}", name)
        return code == 0 and out.strip() == "true"

    def until(self, found: Callable[[], bool], every: int = 5) -> bool:
        deadline = self.clock() + self.wait
        while True:
            if found():
                return True
            if self.clock() >= deadline:
                return False
            self.sleep(every)

    def intake_took(self, since: str, what: str) -> str | None:
        """Intake's own line for an alert it took after `since`, or None."""
        code, out = self.docker("logs", "--since", since, self.intake)
        for line in out.splitlines() if code == 0 else []:
            if " took " in line and what in line:
                return line.split(" took ", 1)[1].strip()
        return None


def stamp(clock) -> str:
    return datetime.fromtimestamp(clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- trace --------------------------------------------------------------------------------------------
def canary(stack: Stack, marker: str) -> tuple[str, str]:
    """Create the canary file, wait for Wazuh's rule to name it, remove it. (outcome, sentence)."""
    path = stack.watched / f"aegis-trace-{marker}"
    if not stack.running(stack.manager):
        return BLOCKED, f"the Wazuh manager ({stack.manager}) is not running here"
    try:
        path.touch(exist_ok=False)
    except OSError as error:
        return BLOCKED, f"cannot create {path}: {error.strerror or error}. Run it as a user who may write there, or set AEGIS_WATCHED_ETC"
    try:
        def named() -> bool:
            code, out = stack.docker("exec", stack.manager, "grep", "-F", f"aegis-trace-{marker}", "/var/ossec/logs/alerts/alerts.json")
            return code == 0 and any(f'"id":"{TRACE_RULE}"' in line.replace(" ", "") for line in out.splitlines())
        if stack.until(named):
            return ANSWERED, f"Wazuh rule {TRACE_RULE} named {path.name}"
        return SILENT, (f"Wazuh did not raise rule {TRACE_RULE} for {path} in {stack.wait} seconds. Is the agent watching that "
                        "folder, and has the tuning script installed the starter lesson detection-trace-canary?")
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def trace(stack: Stack, marker: str | None) -> int:
    marker = marker or f"t{int(stack.clock())}"
    if not MARKER.fullmatch(marker):
        stack.out("the marker is letters, digits, dot, underscore and hyphen only")
        return 2
    since = stamp(stack.clock)
    stack.out(f"trace {marker}: one empty file named aegis-trace-{marker} in {stack.watched}, then nothing else is touched")
    outcome, sentence = canary(stack, marker)
    stack.out(f"  1 the detector    {outcome}: {sentence}")
    if outcome != ANSWERED:
        return 2 if outcome == BLOCKED else 1
    took = None
    if stack.until(lambda: stack.intake_took(since, f"wazuh {TRACE_RULE} ") is not None):
        took = stack.intake_took(since, f"wazuh {TRACE_RULE} ")
    if took is None:
        stack.out(f"  2 intake          {SILENT}: the manager raised the alert and intake ({stack.intake}) did not log taking it. "
                  "Check the intake token the manager holds and the address it posts to")
        return 1
    stack.out(f"  2 intake          {ANSWERED}: {took}")
    told = took.split(", told ", 1)[1] if ", told " in took else ""
    if told:
        stack.out(f"  3 a person        told on: {told}. Look for \"aegis-trace-{marker}\" there")
        return 0
    stack.out("  3 a person        NOBODY was told: intake took the alert and no channel is switched on. Add a channel's secret")
    return 1


# ---- drill attack -------------------------------------------------------------------------------------
def probe_container(stack: Stack, marker: str) -> tuple[str, str]:
    """A container reads the password file. Falco's stock rule must name the container."""
    if not stack.running(stack.falco):
        return BLOCKED, f"Falco ({stack.falco}) is not running here"
    name, since = f"aegis-drill-{marker}", stamp(stack.clock)
    code, out = stack.docker("run", "--rm", "--name", name, "alpine:3.20", "cat", "/etc/shadow", timeout=180)
    if code == 125:
        return BLOCKED, f"the probe container did not start: {out.strip()[-160:]}"

    def seen() -> bool:
        code, events = stack.docker("exec", stack.falco, "grep", "-F", name, stack.falco_events)
        return code == 0 and any('"rule"' in line for line in events.splitlines())
    if not stack.until(seen):
        return SILENT, f"a container read /etc/shadow and Falco said nothing about {name} in {stack.wait} seconds"
    # The detector answering is half of it: the event must also reach intake, or nobody is told.
    if stack.until(lambda: stack.intake_took(since, "falco ") is not None):
        return ANSWERED, f"Falco named the container {name} reading /etc/shadow, and intake took it ({stack.intake_took(since, 'falco ')})"
    return SILENT, (f"Falco named the container {name}, and intake ({stack.intake}) never took the event: nobody would be told. "
                    "Is falcosidekick running, and can it read the intake token?")


def probe_web(stack: Stack, marker: str) -> tuple[str, str]:
    """A burst of probing requests from a documentation address in the web log. CrowdSec must decide on it."""
    if not stack.web_logs:
        return BLOCKED, "AEGIS_WEB_LOGS is not set, so there is no web log to write the probe into"
    engine = next((c for c in (stack.crowdsec_agent, stack.crowdsec) if stack.running(c)), None)
    if engine is None:
        return BLOCKED, f"CrowdSec ({stack.crowdsec_agent} or {stack.crowdsec}) is not running here"
    when = datetime.fromtimestamp(stack.clock(), timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    # Written through a small container, so that a folder and a Docker volume are served alike.
    # The file is created first and left alone for a few seconds: CrowdSec reads a file it has just
    # found from its END, so a burst written with the file's first breath is never seen (measured twice).
    script = (': >> /logs/aegis-drill.log; sleep 8; i=0; while [ $i -lt 60 ]; do echo "$ADDRESS - - [$WHEN] \\"GET /aegis-drill-$MARKER/$i.php HTTP/1.1\\" 404 0 \\"-\\" \\"aegis-drill\\"" '
              '>> /logs/aegis-drill.log || exit 1; i=$((i+1)); done')
    code, out = stack.docker("run", "--rm", "-v", f"{stack.web_logs}:/logs", "-e", f"ADDRESS={PROBE_ADDRESS}", "-e", f"WHEN={when}",
                             "-e", f"MARKER={marker}", "alpine:3.20", "sh", "-c", script, timeout=180)
    if code != 0:
        return BLOCKED, f"cannot write the probe into {stack.web_logs}: {out.strip()[-160:]}"

    def decided() -> bool:
        code, out = stack.docker("exec", engine, "cscli", "decisions", "list", "--ip", PROBE_ADDRESS, "-o", "json")
        return code == 0 and PROBE_ADDRESS in out
    try:
        if stack.until(decided):
            return ANSWERED, f"CrowdSec decided against {PROBE_ADDRESS} after 60 probing requests"
        return SILENT, f"60 probing requests from one address and CrowdSec decided nothing in {stack.wait} seconds"
    finally:
        stack.docker("exec", engine, "cscli", "decisions", "delete", "--ip", PROBE_ADDRESS)


def drill_attack(stack: Stack) -> int:
    marker = uuid.uuid4().hex[:8]
    stack.out(f"drill attack {marker}: three harmless probes. Nothing is exploited and no data is touched.")
    probes = [("a container reads the password file", probe_container), ("a file appears in the watched folder", canary),
              ("a burst of probing web requests", probe_web)]
    outcomes = []
    for title, probe in probes:
        outcome, sentence = probe(stack, marker)
        outcomes.append(outcome)
        stack.out(f"  {outcome:<13} {title}: {sentence}")
    if SILENT in outcomes:
        stack.out("FAILED: a detector was given something to see and stayed silent. Fix that before anything else.")
        return 1
    if BLOCKED in outcomes:
        stack.out("INCOMPLETE: a probe could not be run here, which proves nothing about that detector.")
        return 2
    stack.out("PASSED: every detector answered.")
    return 0


# ---- report -------------------------------------------------------------------------------------------
def _json_lines(text: str):
    for line in text.splitlines():
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except ValueError:
                continue


def _when(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00")).replace("+0000", "+00:00"))
    except (ValueError, AttributeError):
        return None


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def report(stack: Stack, days: int) -> int:
    hours, out = days * 24, stack.out
    start = datetime.fromtimestamp(stack.clock(), timezone.utc) - timedelta(days=days)
    unread = []
    out(f"SECURITY REPORT, the last {plural(days, 'day')} (since {start:%Y-%m-%d %H:%M} UTC)")
    out("")

    out("WHAT WAS SEEN")
    code, text = stack.docker("exec", stack.manager, "sh", "-c",
                              f"cat /var/ossec/logs/alerts/alerts.json; find /var/ossec/logs/alerts -name '*.json.gz' -mtime -{days} "
                              "-exec zcat {} +", timeout=300)
    told_rules: Counter = Counter()
    if code != 0 and not text.lstrip().startswith("{"):
        unread.append(f"Wazuh's alerts ({stack.manager})")
    else:
        alerts = [a for a in _json_lines(text) if (_when(a.get("timestamp", "")) or start) >= start]
        levels = Counter("told" if int(a["rule"]["level"]) >= 10 else "review" if int(a["rule"]["level"]) >= 7 else "recorded"
                         for a in alerts if isinstance(a.get("rule"), dict))
        out(f"  Wazuh raised {plural(len(alerts), 'alert')}: {levels['told']} at the level a person is told of, "
            f"{levels['review']} worth a look, {levels['recorded']} only recorded.")
        # By rule, loudest first. One rule can carry many descriptions (a benchmark's every check), so
        # a rule is one line with its commonest description, never a line per description.
        by_rule: dict[str, Counter] = {}
        level_of: dict[str, int] = {}
        for a in alerts:
            rule = a.get("rule")
            if isinstance(rule, dict) and int(rule["level"]) >= 7:
                by_rule.setdefault(rule["id"], Counter())[rule.get("description", "")] += 1
                level_of[rule["id"]] = max(level_of.get(rule["id"], 0), int(rule["level"]))
        ranked = sorted(by_rule, key=lambda r: (-level_of[r], -sum(by_rule[r].values())))
        for rule in ranked[:8]:
            description, _ = by_rule[rule].most_common(1)[0]
            others = len(by_rule[rule]) - 1
            out(f"    {sum(by_rule[rule].values()):>5}  level {level_of[rule]:>2}  rule {rule}: {description}"
                + (f" (and {plural(others, 'other description')})" if others else ""))
        if len(ranked) > 8:
            out(f"           and {plural(len(ranked) - 8, 'more rule')} at level 7 or above")
        told_rules = Counter(a["rule"]["id"] for a in alerts if isinstance(a.get("rule"), dict) and int(a["rule"]["level"]) >= 10)
    code, text = stack.docker("exec", stack.falco, "cat", stack.falco_events, timeout=300)
    if code != 0:
        unread.append(f"Falco's events ({stack.falco})")
    else:
        events = Counter((e.get("rule", ""), e.get("priority", "")) for e in _json_lines(text)
                         if e.get("rule") and (_when(e.get("time", "")) or start) >= start)
        out(f"  Falco raised {plural(sum(events.values()), 'event')} about what containers and the host did.")
        for (rule, priority), count in events.most_common(8):
            out(f"    {count:>5}  {priority}: {rule}")

    out("")
    out("WHAT WAS STOPPED")
    engines = [c for c in (stack.crowdsec, stack.crowdsec_agent) if stack.running(c)]
    if not engines:
        unread.append(f"CrowdSec ({stack.crowdsec})")
    else:
        code, text = stack.docker("exec", engines[0], "cscli", "alerts", "list", "--since", f"{hours}h", "-o", "json", "-l", "5000", timeout=120)
        try:
            found = json.loads(text) or [] if code == 0 else None
        except ValueError:
            found = None
        if found is None:
            unread.append(f"CrowdSec's alerts ({engines[0]})")
        else:
            scenarios = Counter(a.get("scenario", "") for a in found)
            addresses = {(a.get("source") or {}).get("value") for a in found} - {None, ""}
            out(f"  CrowdSec acted {plural(len(found), 'time')} against {plural(len(addresses), 'address', 'addresses')}.")
            for scenario, count in scenarios.most_common(8):
                out(f"    {count:>5}  {scenario}")
        code, text = stack.docker("exec", engines[0], "cscli", "decisions", "list", "-o", "json", timeout=120)
        try:
            live = json.loads(text) or [] if code == 0 else None
        except ValueError:
            live = None
        if live is not None:
            bans = sum(len(a.get("decisions") or []) for a in live)
            out(f"  {plural(bans, 'address is', 'addresses are')} banned right now.")

    out("")
    out("WHO WAS TOLD")
    code, text = stack.docker("logs", "--since", f"{hours}h", stack.intake, timeout=300)
    if code != 0:
        unread.append(f"intake's log ({stack.intake})")
    else:
        took = [line.split(" took ", 1)[1] for line in text.splitlines() if " took " in line]
        told = [line for line in took if ", told " in line]
        ladder = Counter(m.group(1) for m in (re.search(r"hooks for (\w+) on", line) for line in text.splitlines()) if m)
        watches = [line.split(" watch ", 1)[1] for line in text.splitlines() if " aegis-intake watch " in line]
        refused = sum(1 for line in text.splitlines() if "rules refused on" in line)
        out(f"  Intake took {plural(len(took), 'alert')} and told a person of {len(told)}.")
        if took and not told:
            out("    NOBODY was told of any of them. If a channel should be on, its secret is missing.")
        for event, count in ladder.items():
            out(f"  The response ladder: {plural(count, event)} called the product's hooks.")
        for line in watches[-5:]:
            out(f"  A watch found: {line}")
        if refused:
            out(f"  {plural(refused, 'host')} refused the rules it was offered. That is a finding: read intake's log.")
        if told_rules and not told:
            out(f"  Wazuh raised {sum(told_rules.values())} at the telling level and intake logged none: check the manager's token.")

    out("")
    if unread:
        out("COULD NOT BE READ (so nothing above speaks for these):")
        for source in unread:
            out(f"  {source}")
        return 2
    out("Every source was read.")
    return 0


# ---- index --------------------------------------------------------------------------------------------
def index(stack: Stack, action: str) -> int:
    compose = shlex.split(stack.env.get("AEGIS_COMPOSE", "docker compose"))
    services = ["wazuh-indexer", "wazuh-dashboard"]
    if action == "up":
        code, out = stack.run([*compose, "--profile", "index", "up", "-d", *services], 900)
        stack.out(out.strip()[-600:] if code else "The index and its dashboard are up. They hold 3 GB of memory: run `aegis index down` when you have looked. A manager that was already running sends its alerts to the index only after it restarts once.")
    else:
        code, out = stack.run([*compose, "--profile", "index", "stop", *services], 300)
        stack.out(out.strip()[-600:] if code else "The index and its dashboard are stopped. Their data is kept. The manager goes on recording every alert in its own log, and `aegis report` reads that log with the index down.")
    return 1 if code else 0


def main(argv: list[str] | None = None, stack: Stack | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("report").add_argument("--days", type=int, default=7)
    commands.add_parser("trace").add_argument("marker", nargs="?")
    commands.add_parser("drill").add_argument("what", choices=["attack"])
    commands.add_parser("index").add_argument("action", choices=["up", "down"])
    args = parser.parse_args(argv)
    stack = stack or Stack()
    if args.command == "report":
        if not 1 <= args.days <= 365:
            parser.error("--days is a whole number from 1 to 365")
        return report(stack, args.days)
    if args.command == "trace":
        return trace(stack, args.marker)
    if args.command == "drill":
        return drill_attack(stack)
    return index(stack, args.action)


if __name__ == "__main__":
    raise SystemExit(main())
