"""Prove a rendered set with each detector's own tool, in a container pinned by tune/pins.json.

Every proof returns {"name", "ok", "detail", "result"}. ok is True or False when the proof ran, and
None when it could not run (no Docker, image missing), in which case result is "could not run".
A proof that could not run is never a pass.

What is and is not replayed, said plainly:
  Wazuh     syslog and JSON lines go through wazuh-logtest in the pinned manager image. File integrity
            and rootcheck events cannot be pasted into the tester, so those samples are replayed in
            Python against the rendered rules' own patterns, in the order Wazuh tries them (a parent's
            children in file order, first match wins). That proves the patterns and the order, not that
            Wazuh names the fields as the rules do; a wrong field name makes a rule never match, so the
            failure is noise, never a missed alert.
  Falco     the pinned image loads the stock rules plus ours (falco -V), which refuses a bad file.
            Replaying events needs a privileged eBPF run, so each sample is checked in Python against
            the lesson's own match.
  CrowdSec  cscli explain needs the hub's collections over the network, so it is not run. The YAML is
            parsed and each sample request is checked in Python against the lesson's own match.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable

import yaml

from tune import render

PINS = json.loads((Path(__file__).with_name("pins.json")).read_text())["images"]
PARENT_LEVEL = {"550": 7, "553": 7, "554": 5, "510": 7}
# (return code, stdout, stderr)
Runner = Callable[[list[str], int], tuple[int, str, str]]


def subprocess_runner(argv: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout} seconds"
    except FileNotFoundError as error:
        return 127, "", str(error)
    return done.returncode, done.stdout, done.stderr


def result(name: str, ok: bool | None, detail: str) -> dict:
    return {"name": name, "ok": ok, "detail": detail,
            "result": "could not run" if ok is None else ("passed" if ok else "failed")}


def docker_available(runner: Runner) -> str | None:
    """None when Docker answers, otherwise the reason it does not."""
    if not shutil.which("docker") and runner is subprocess_runner:
        return "Docker is not installed"
    code, _, err = runner(["docker", "info", "--format", "{{.ServerVersion}}"], 60)
    return None if code == 0 else f"Docker does not answer ({err.strip()[:120] or 'no reply'})"


def samples_of(lessons: list[dict], detector: str) -> list[tuple[dict, dict]]:
    out = []
    for lesson in sorted((l for l in lessons if l["detector"] == detector and l.get("enabled", True)),
                         key=lambda l: l["slug"]):
        for sample in lesson.get("samples", []):
            out.append((lesson, sample))
    return out


# ---------------------------------------------------------------------------------------------
# Wazuh
# ---------------------------------------------------------------------------------------------
def prove_wazuh_wellformed(files: dict[str, str]) -> dict:
    for path in ("wazuh/local_rules.xml", "wazuh/ossec_fragment.xml"):
        try:
            ET.fromstring(f"<root>{files[path]}</root>")
        except (ET.ParseError, KeyError) as error:
            return result("wazuh.xml-wellformed", False, f"{path}: {error}")
    return result("wazuh.xml-wellformed", True, "the rules and the manager fragment are well-formed XML")


def role_to_host(line: str, settings: dict) -> str:
    """Sample lines name servers by role. A syslog line carries its host as the second word."""
    words = line.split(" ", 2)
    if len(words) == 3 and words[0][:1].isdigit() and words[1] in settings["hosts"]:
        words[1] = settings["hosts"][words[1]]
        return " ".join(words)
    return line


def _rules_of(rules_xml: str) -> list[ET.Element]:
    return list(ET.fromstring(f"<root>{rules_xml}</root>").iter("rule"))


def replay_offline(rules_xml: str, sample: dict, settings: dict) -> tuple[str, int]:
    """Where a file-integrity or rootcheck event lands, in the order Wazuh tries a parent's children."""
    expect = sample["expect"]
    via = expect.get("via", "logtest")
    if via == "syscheck":
        event = json.loads(sample["line"])
        sid, agent, text = str(event["sid"]), event["agent"], ""
        fields = {"file": event["file"], "changed_attributes": event["changed_attributes"],
                  "size_before": event["size_before"]}
    else:
        sid, agent, text, fields = str(expect.get("sid", 510)), expect["agent"], sample["line"], {}
    host = settings["hosts"].get(agent, agent)
    for rule in _rules_of(rules_xml):
        if sid not in (rule.findtext("if_sid") or "").split(","):
            continue
        ok = True
        for field in rule.findall("field"):
            value = fields.get(field.get("name"))
            if value is None or not re.search(field.text, value):
                ok = False
        regex = rule.findtext("regex")
        if regex and (via == "syscheck" or not re.search(regex, text)):
            ok = False
        hostname = rule.findtext("hostname")
        if hostname and not re.search(hostname, host):
            ok = False
        if ok:
            return rule.get("id"), int(rule.get("level"))
    return sid, PARENT_LEVEL.get(sid, 0)


def judge_wazuh(lesson: dict, sample: dict, rule: str, level: int, own_id: int) -> str | None:
    """None when the sample landed where it must, otherwise a sentence."""
    expect = sample["expect"]
    if expect.get("any"):          # a line that only leads up to a burst's last one
        return None
    if expect.get("not_rule"):     # one short of a burst's count: its rule must not have fired yet
        return (f"rule {rule} fired one line short of its count" if rule == expect["not_rule"] else None)
    if sample["kind"] == "ours":
        wanted = str(expect.get("rule", own_id))
        if rule != wanted or level > 5 or level >= 10:
            return (f"our own line landed on rule {rule} at level {level}, not on its quiet rule {wanted} "
                    f"(a quiet rule stays at or below level 5)")
        return None
    if rule != str(expect["rule"]) or level != int(expect["level"]):
        return (f"the look-alike landed on rule {rule} at level {level}; it must still reach rule "
                f"{expect['rule']} at level {expect['level']}")
    return None


def prove_wazuh_offline(files: dict[str, str], lessons: list[dict], settings: dict,
                        extra: list[tuple[dict, dict]] | None = None) -> dict:
    """`extra` are the file-integrity and rootcheck samples of a consumer's own rule files."""
    ids = render.wazuh_rule_ids(lessons)
    checked, problems = 0, []
    for lesson, sample in samples_of(lessons, "wazuh") + list(extra or []):
        if sample["expect"].get("via", "logtest") == "logtest":
            continue
        rule, level = replay_offline(files["wazuh/local_rules.xml"], sample, settings)
        checked += 1
        why = judge_wazuh(lesson, sample, rule, level, ids.get(lesson["slug"], 0))
        if why:
            problems.append(f"{lesson['slug']} ({sample['kind']}): {why}")
    if problems:
        return result("wazuh.samples-offline", False, "; ".join(problems))
    return result("wazuh.samples-offline", True,
                  f"{checked} file-integrity and rootcheck samples replayed in Python against the rendered rules")


LOGTEST_SCRIPT = """
cd /var/ossec
cp data_tmp/exclusion/var/ossec/etc/internal_options.conf etc/
chown root:wazuh etc/internal_options.conf; chmod 640 etc/internal_options.conf
cp /r/local_rules.xml etc/rules/local_rules.xml; chown root:wazuh etc/rules/local_rules.xml
bin/wazuh-logtest-legacy -v < /s/lines.txt 2>&1 | grep -E "^\\*\\*Phase 1|Rule id:|Level:|CRITICAL|ERROR.*(rules|xml)" || true
"""


def parse_logtest(output: str) -> list[tuple[str | None, int | None]]:
    """One (rule, level) per input line, in order; (None, None) when no rule matched."""
    blocks = re.split(r"^\*\*Phase 1.*$", output, flags=re.M)[1:]
    verdicts = []
    for block in blocks:
        rule = re.search(r"Rule id: '(\d+)'", block)
        level = re.search(r"Level: '(\d+)'", block)
        verdicts.append((rule.group(1) if rule else None, int(level.group(1)) if level else None))
    return verdicts


def logtest_pairs(lessons: list[dict], extra: list[tuple[dict, dict]] | None = None) -> list[tuple[dict, dict]]:
    """The Wazuh samples the real tester replays: syslog and JSON lines. `extra` are the samples of a
    consumer's own rule files, which name the rule and level each line must reach."""
    extra = list(extra or [])
    # Bursts go first: the tester counts across the lines of one session, so a line replayed before a
    # burst would count toward it and its rule would fire early.
    return ([p for p in extra if p[1].get("burst")]
            + [(l, s) for l, s in samples_of(lessons, "wazuh") if s["expect"].get("via", "logtest") == "logtest"]
            + [p for p in extra if not p[1].get("burst")])


def judge_logtest(name: str, out: str, pairs: list[tuple[dict, dict]], lessons: list[dict], where: str) -> dict:
    """Read what wazuh-logtest printed: a refusal of the rules, or one verdict per sample line."""
    if re.search(r"CRITICAL|ERROR", out):
        errors = " ".join(line for line in out.splitlines() if re.search(r"CRITICAL|ERROR", line))[:400]
        return result(name, False, f"Wazuh refused the rules: {errors}")
    verdicts = parse_logtest(out)
    if len(verdicts) != len(pairs):
        return result(name, False, f"the tester answered {len(verdicts)} of {len(pairs)} lines")
    ids = render.wazuh_rule_ids(lessons)
    problems = []
    for (lesson, sample), (rule, level) in zip(pairs, verdicts):
        why = judge_wazuh(lesson, sample, rule or "none", level if level is not None else 0, ids.get(lesson["slug"], 0))
        if why:
            problems.append(f"{lesson['slug']} ({sample['kind']}): {why}")
    if problems:
        return result(name, False, "; ".join(problems))
    return result(name, True, f"{len(pairs)} lines replayed through wazuh-logtest {where}: "
                              "every one of ours landed quiet and every neighbor on its own rule and level")


def prove_wazuh_logtest(files: dict[str, str], lessons: list[dict], settings: dict, runner: Runner,
                        timeout: int = 900, extra: list[tuple[dict, dict]] | None = None) -> dict:
    name = "wazuh.logtest"
    pairs = logtest_pairs(lessons, extra)
    if not pairs:
        return result(name, True, "no syslog or JSON samples to replay")
    why = docker_available(runner)
    if why:
        return result(name, None, f"could not run: {why}")
    pin = PINS["wazuh"]
    with tempfile.TemporaryDirectory() as tmp:
        rules, samples = Path(tmp, "r"), Path(tmp, "s")
        rules.mkdir()
        samples.mkdir()
        (rules / "local_rules.xml").write_text(files["wazuh/local_rules.xml"])
        (samples / "lines.txt").write_text("\n".join(role_to_host(s["line"], settings) for _, s in pairs) + "\n")
        argv = ["docker", "run", "--rm"] + (["--platform", pin["platform"]] if pin["platform"] else []) + [
            "--entrypoint", "bash", "-v", f"{rules}:/r:ro", "-v", f"{samples}:/s:ro", pin["ref"], "-c", LOGTEST_SCRIPT]
        code, out, err = runner(argv, timeout)
    if code != 0 and not out:
        return result(name, None, f"could not run: the pinned Wazuh image did not run ({(err or 'no output').strip()[:200]})")
    return judge_logtest(name, out, pairs, lessons, f"in {pin['ref'].split('@')[0]}")


# ---------------------------------------------------------------------------------------------
# Falco
# ---------------------------------------------------------------------------------------------
class FalcoLoader(yaml.SafeLoader):
    """YAML as Falco reads it: a bare = is a word (an exception's comparison, `comps: [=]`), which the
    stock safe loader refuses as YAML 1.1's value tag."""


FalcoLoader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag != "tag:yaml.org,2002:value"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()}


def load_falco(text: str):
    return yaml.load(text, Loader=FalcoLoader)  # noqa: S506 - a SafeLoader subclass


def prove_falco_yaml(files: dict[str, str]) -> dict:
    count = 0
    for path, text in sorted(files.items()):
        if not path.startswith("falco/"):
            continue
        try:
            data = load_falco(text) or []
        except yaml.YAMLError as error:
            return result("falco.yaml-loads", False, f"{path}: {error}")
        if not isinstance(data, list):
            return result("falco.yaml-loads", False, f"{path} is not a list")
        count += len(data)
    return result("falco.yaml-loads", True, f"{count} macros and rule overrides parse")


def prove_falco_samples(lessons: list[dict]) -> dict:
    checked, problems = 0, []
    for lesson, sample in samples_of(lessons, "falco"):
        event = json.loads(sample["line"])
        hit = render.falco_event_matches(lesson["match"], event)
        checked += 1
        if sample["kind"] == "ours" and not hit:
            problems.append(f"{lesson['slug']}: our own event is not matched, so it would still alarm")
        if sample["kind"] == "neighbor" and hit:
            problems.append(f"{lesson['slug']}: the look-alike is matched, so the exception would hide it")
    if problems:
        return result("falco.samples", False, "; ".join(problems))
    return result("falco.samples", True,
                  f"{checked} events checked in Python against each lesson's own match (Falco itself cannot replay "
                  "events without a privileged eBPF run)")


def prove_falco_load(files: dict[str, str], runner: Runner, timeout: int = 600) -> dict:
    name = "falco.load"
    why = docker_available(runner)
    if why:
        return result(name, None, f"could not run: {why}")
    pin = PINS["falco"]
    with tempfile.TemporaryDirectory() as tmp:
        # Every Falco file of the candidate, in name order as the running Falco loads them: ours, then
        # a consumer's own.
        names = sorted(p for p in files if p.startswith("falco/"))
        for path in names:
            Path(tmp, Path(path).name).write_text(files[path])
        argv = ["docker", "run", "--rm"] + (["--platform", pin["platform"]] if pin["platform"] else []) + [
            "--entrypoint", "/usr/bin/falco", "-v", f"{tmp}:/v:ro", pin["ref"], "-V", "/etc/falco/falco_rules.yaml"]
        for path in names:
            argv += ["-V", f"/v/{Path(path).name}"]
        code, out, err = runner(argv, timeout)
    text = (out + err).strip()
    if code == 0:
        return result(name, True, f"falco -V loads the stock rules plus ours in {pin['ref'].split('@')[0]}")
    if code in (124, 125, 126, 127):
        return result(name, None, f"could not run: {text[:200]}")
    return result(name, False, f"Falco refused the rules: {text[:400]}")


# ---------------------------------------------------------------------------------------------
# CrowdSec
# ---------------------------------------------------------------------------------------------
NGINX = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+) [^"]*" (\d{3}) ')


def prove_crowdsec_yaml(files: dict[str, str]) -> dict:
    count = 0
    for path, text in sorted(files.items()):
        if not path.startswith("crowdsec/") or not path.endswith((".yaml", ".yml")):
            continue
        try:
            docs = [d for d in yaml.safe_load_all(text) if d is not None]
        except yaml.YAMLError as error:
            return result("crowdsec.yaml-loads", False, f"{path}: {error}")
        for doc in docs:
            trusts = doc.get("whitelist") if isinstance(doc.get("whitelist"), dict) else {}
            if "parsers" in path and not (doc.get("name") and doc.get("filter")
                                          and (trusts.get("expression") or trusts.get("ip") or trusts.get("cidr"))):
                return result("crowdsec.yaml-loads", False, f"{path}: a parser needs a name, a filter, and expressions, "
                                                            "addresses or ranges to trust")
            if path.endswith("profiles.yaml") and not (doc.get("name") and doc.get("decisions")):
                return result("crowdsec.yaml-loads", False, f"{path}: a profile needs a name and decisions")
            if "notifications" in path and doc.get("type") != "file":
                return result("crowdsec.yaml-loads", False, f"{path}: the notifier must be a file")
        count += 1
    return result("crowdsec.yaml-loads", True, f"{count} CrowdSec files parse with the keys each kind needs; "
                                               "cscli explain was not run (it needs the hub's collections over the network)")


def prove_crowdsec_samples(lessons: list[dict]) -> dict:
    checked, problems = 0, []
    for lesson, sample in samples_of(lessons, "crowdsec"):
        found = NGINX.match(sample["line"])
        if not found:
            problems.append(f"{lesson['slug']}: a sample is not an nginx access-log line")
            continue
        ip, method, path, status = found.groups()
        request = {"ip": ip, "method": method, "path": path, "status": status}
        trusted = render.crowdsec_request_trusted(lesson["match"], request, sample["expect"].get("lists"))
        checked += 1
        if sample["kind"] == "ours" and not trusted:
            problems.append(f"{lesson['slug']}: our own request is not trusted, so it could still earn a ban")
        if sample["kind"] == "neighbor" and trusted:
            problems.append(f"{lesson['slug']}: the look-alike is trusted, so it could never earn a ban")
    if problems:
        return result("crowdsec.samples", False, "; ".join(problems))
    return result("crowdsec.samples", True,
                  f"{checked} requests checked in Python against each trust lesson's own match "
                  "(cscli explain was not run: it needs the hub's collections over the network)")


# ---------------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------------
# The detectors prove a candidate themselves
# ---------------------------------------------------------------------------------------------
class Detectors:
    """The proofs that need a detector's own program, run by the detectors themselves.

    The tuning script's container has neither the programs nor a Docker socket. So it writes a
    CANDIDATE (the rendered files, the Wazuh sample lines, and last of all a file named READY) into a
    folder every detector can read, and each detector's container answers with its own tester
    (deploy/images/aegis-rules.sh) into a folder this script can read: <name>.out, <name>.rc and,
    last, <name>.done. Nothing live changes until every detector asked has said yes.
    """
    CHECKS = {"falco": "falco.load", "wazuh": "wazuh.logtest", "crowdsec": "crowdsec.load"}

    def __init__(self, candidate_dir: str | Path, verdict_dir: str | Path, names=("falco", "wazuh", "crowdsec"),
                 wait: int = 180, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.candidates, self.verdicts = Path(candidate_dir), Path(verdict_dir)
        self.names, self.wait, self.sleep, self.clock = tuple(names), wait, sleep, clock

    def write_candidate(self, files: dict[str, str], samples: str) -> str:
        """Write one candidate and return its name. Earlier candidates go: only the newest is ever judged."""
        self.candidates.mkdir(parents=True, exist_ok=True)
        for old in self.candidates.iterdir():
            if old.is_dir():
                shutil.rmtree(old, ignore_errors=True)
        name = uuid.uuid4().hex[:12]
        root = self.candidates / name
        for path, text in sorted(files.items()):
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text)
        (root / "wazuh").mkdir(parents=True, exist_ok=True)
        (root / "wazuh" / "samples.txt").write_text(samples)
        (root / "READY").write_text("")       # last: a detector never reads a half-written candidate
        return name

    def answers(self, name: str) -> dict[str, tuple[int, str] | None]:
        """Wait for each detector's answer, up to the limit. None for one that never answered."""
        got: dict[str, tuple[int, str] | None] = {n: None for n in self.names}
        deadline = self.clock() + self.wait
        while True:
            for detector in self.names:
                folder = self.verdicts / name
                if got[detector] is None and (folder / f"{detector}.done").is_file():
                    try:
                        code = int((folder / f"{detector}.rc").read_text().strip())
                    except (OSError, ValueError):
                        code = 125
                    try:
                        out = (folder / f"{detector}.out").read_text(errors="replace")
                    except OSError:
                        out = ""
                    got[detector] = (code, out)
            if all(v is not None for v in got.values()) or self.clock() >= deadline:
                return got
            self.sleep(1)

    def prove(self, files: dict[str, str], lessons: list[dict], settings: dict,
              extra: list[tuple[dict, dict]] | None = None) -> list[dict]:
        pairs = logtest_pairs(lessons, extra)
        samples = "".join(role_to_host(s["line"], settings) + "\n" for _, s in pairs)
        got = self.answers(self.write_candidate(files, samples))
        checks = []
        for detector, check in self.CHECKS.items():
            if detector not in self.names:
                # Not asked is the operator's own word that this host does not run it (a host with only
                # Falco says "falco"). It is never a pass, and it does not hold the install back the way a
                # detector that was asked and gave no answer does: `asked` False says which it is.
                checks.append({**result(check, None, f"could not run: {detector} was not among the detectors asked"),
                               "asked": False})
                continue
            answer = got[detector]
            if answer is None:
                checks.append(result(check, None, f"could not run: {detector} gave no answer in {self.wait} seconds "
                                                  "(is its container up, with the rule volume and the verdict volume?)"))
                continue
            code, out = answer
            if detector == "wazuh":
                checks.append(judge_logtest(check, out, pairs, lessons, "inside the running manager"))
            elif code == 0:
                checks.append(result(check, True, f"{detector}'s own tester, inside its running container, loaded the candidate"))
            else:
                checks.append(result(check, False, f"{detector} refused the candidate: {out.strip()[-400:] or f'exit {code}'}"))
        return checks


def prove(files: dict[str, str], lessons: list[dict], settings: dict | None = None, *,
          runner: Runner = subprocess_runner, docker: bool = True, detectors: Detectors | None = None,
          extra: list[tuple[dict, dict]] | None = None, replays: dict[str, list[dict]] | None = None,
          offline_extra: list[tuple[dict, dict]] | None = None) -> list[dict]:
    cfg = render.merged_settings(settings)
    replays = replays or {}
    wanted = [(n, replays.get(d) or []) for d, n in (("crowdsec", "crowdsec.explain"), ("falco", "falco.live"))]
    checks = [
        prove_wazuh_wellformed(files),
        prove_wazuh_offline(files, lessons, cfg, offline_extra),
        prove_falco_yaml(files),
        prove_falco_samples(lessons),
        prove_crowdsec_yaml(files),
        prove_crowdsec_samples(lessons),
    ]
    if detectors is not None:
        checks += detectors.prove(files, lessons, cfg, extra)
        # A replay starts a detector's image through Docker, which the tuning container does not have.
        checks += [result(n, None, f"could not run: {len(items)} replays need Docker; run them in your pipeline "
                                   "with prove DIR --docker") for n, items in wanted if items]
    elif docker:
        from tune import replay
        checks.append(prove_falco_load(files, runner))
        checks.append(prove_wazuh_logtest(files, lessons, cfg, runner, extra=extra))
        if replays.get("crowdsec"):
            checks.append(replay.prove_crowdsec_explain(files, replays["crowdsec"], runner, cfg))
        if replays.get("falco"):
            checks.append(replay.prove_falco_live(files, replays["falco"], runner))
    else:
        checks.append(result("falco.load", None, "could not run: Docker proofs were switched off"))
        checks.append(result("wazuh.logtest", None, "could not run: Docker proofs were switched off"))
        checks += [result(n, None, "could not run: Docker proofs were switched off") for n, items in wanted if items]
    return checks
