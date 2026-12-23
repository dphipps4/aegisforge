"""A consumer's own folder, mounted read-only at /config. Everything here is theirs and lives in
their repository; nothing in it is a secret.

    lessons/*.yaml             their lessons: a list of {detector, slug, title, kind, match, action, reason},
                               each with optional samples. Loaded into the tables with origin 'consumer',
                               by slug, so a lesson whose file is removed leaves the tables too.
    samples/*.json             more samples: a list of {lesson, kind: ours|neighbor, line, expect}, or for a
                               Wazuh rule file of theirs {rule_file, line, expect: {rule, level}}, or a
                               replay that runs a detector for real (tune/replay.py). Or a SET for their
                               Wazuh rule files, one object: fires and lines (a line, the rule and level it
                               must reach), silent (a line no rule may take), bursts (a line, how many times,
                               and the rule the last one must reach), syscheck and rootcheck (events the
                               rule tester cannot take, replayed in Python).
    rules/falco/*.yaml         their own Falco rules, macros and lists, and their changes to stock rules
    rules/wazuh/*.xml          their own Wazuh rules, any id Wazuh keeps for custom rules (100000 to 120000)
    rules/crowdsec/scenarios/*.yaml   their own CrowdSec scenarios
    rules/crowdsec/whitelists/*.yaml  their own whitelist parsers (requests CrowdSec must never ban)
    rules/crowdsec/acquis/*.yaml      their own acquisition files (which logs CrowdSec reads)
    rules/crowdsec/profiles.yaml      their own remediation profiles, in place of the rendered ones
    rules/crowdsec/notifications/*.yaml   their own notifiers, for a profile of theirs to name (files only)
    rules/scan/*.yaml          their own rules for the scanner (semgrep's format); only the scanner reads them
    hooks.yaml                 what the response ladder calls on trip and on release
    ladder.conf                the response ladder's settings on the data server: KEY=VALUE lines, never executed

A rule file brings what is theirs, including what they ran before they met AegisForge: their rule
numbers, their appended conditions and overrides of stock Falco rules, their whitelists. Every change
to a rule the folder does not define is NAMED in the proof, so nothing is quieted unseen. What a rule
file may never do is switch a rule off, overwrite a Wazuh rule, or touch a floor: the floors hold for
rule files too (check_rules).

    aegis_tune.py prove /config      proves the folder with no database: the starter lessons and theirs,
                                     the floors, every sample replayed. Their own pipeline runs it.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

DETECTORS = ("falco", "crowdsec", "wazuh")
KINDS = ("quiet", "level", "threshold", "switch", "trust")
LESSON_KEYS = {"detector", "slug", "title", "kind", "match", "action", "reason", "enabled", "samples",
               "seen_count", "seen_period"}
CONSUMER_IDS = (100000, 120000)      # Wazuh's own range for custom rules. A consumer may use any of it.
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
HOOK_EVENTS = ("trip", "release")
OUR_NOTIFIER = "aegis_intake"        # the notifier the compose file gives the engine (crowdsec-notify-intake)
SET_PARTS = ("fires", "lines", "silent", "bursts", "syscheck", "rootcheck")


class Folder:
    """What a consumer's folder holds, read once. `problems` lists everything wrong with its form, each
    naming its file; a folder with problems is never applied."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.problems: list[str] = []
        self.lessons: list[dict] = []
        self.rules: dict[str, str] = {}             # "falco/<name>.yaml" -> text, as the consumer named them
        self.rule_samples: list[dict] = []          # samples for their Wazuh rule files
        self.replays: dict[str, list[dict]] = {"crowdsec": [], "falco": []}   # see tune/replay.py
        self.hooks: dict[str, list[dict]] = {}
        self.scan_rules: list[str] = []             # names under rules/scan/, read only by the scanner
        self.stood_in: list[str] = []               # their Wazuh rules a floor stands in for (see add_rules)
        self.aside: list[str] = []                  # our lessons that stand aside for their rule of the same number
        if not self.root.is_dir():
            self.problems.append(f"{self.root} is not a folder")
            return
        self._read_lessons()
        self._read_samples()
        self._read_rules()
        self._read_hooks()
        self._read_ladder()

    # ---- reading ------------------------------------------------------------------------------
    def _load(self, path: Path):
        try:
            text = path.read_text()
            return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
        except (OSError, ValueError, yaml.YAMLError) as error:
            self.problems.append(f"{path.relative_to(self.root)}: cannot be read: {str(error).splitlines()[0][:160]}")
            return None

    def _read_lessons(self) -> None:
        seen: dict[tuple[str, str], str] = {}
        for path in sorted((self.root / "lessons").glob("*.y*ml")) if (self.root / "lessons").is_dir() else []:
            where = str(path.relative_to(self.root))
            data = self._load(path)
            for number, item in enumerate(data if isinstance(data, list) else [data] if isinstance(data, dict) else [], 1):
                label = f"{where}, lesson {number}"
                if not isinstance(item, dict):
                    self.problems.append(f"{label}: is not a set of fields")
                    continue
                unknown = sorted(set(item) - LESSON_KEYS)
                missing = [k for k in ("detector", "slug", "title", "kind", "reason") if not item.get(k)]
                if unknown or missing:
                    self.problems.append(f"{label}: " + "; ".join(
                        ([f"unknown fields {', '.join(unknown)}"] if unknown else [])
                        + ([f"missing {', '.join(missing)}"] if missing else [])))
                    continue
                if item["detector"] not in DETECTORS or item["kind"] not in KINDS or not SLUG.fullmatch(str(item["slug"])):
                    self.problems.append(f"{label}: detector must be one of {', '.join(DETECTORS)}, kind one of "
                                         f"{', '.join(KINDS)}, and slug lowercase letters, digits and hyphens")
                    continue
                key = (item["detector"], item["slug"])
                if key in seen:
                    self.problems.append(f"{label}: the slug {item['slug']} is already used in {seen[key]}")
                    continue
                seen[key] = where
                self.lessons.append({
                    "id": f"consumer:{item['detector']}:{item['slug']}", "detector": item["detector"], "slug": item["slug"],
                    "title": str(item["title"]), "kind": item["kind"], "match": item.get("match") or {},
                    "action": item.get("action") or {}, "reason": str(item["reason"]),
                    "seen_count": item.get("seen_count"), "seen_period": str(item.get("seen_period") or ""),
                    "floor": False, "enabled": item.get("enabled", True) is not False, "origin": "consumer",
                    "samples": [s for s in (self._sample(x, label) for x in item.get("samples") or []) if s],
                    "file": where})

    def _sample(self, item, label: str) -> dict | None:
        if not isinstance(item, dict) or item.get("kind") not in ("ours", "neighbor") or "line" not in item:
            self.problems.append(f"{label}: a sample needs kind (ours or neighbor) and line")
            return None
        line = item["line"]
        return {"kind": item["kind"], "line": line if isinstance(line, str) else json.dumps(line),
                "expect": item.get("expect") or {}, "note": str(item.get("note") or "")}

    def _read_samples(self) -> None:
        by_slug: dict[str, list[dict]] = {}
        for lesson in self.lessons:
            by_slug.setdefault(lesson["slug"], []).append(lesson)
        for path in sorted((self.root / "samples").glob("*.json")) if (self.root / "samples").is_dir() else []:
            where = str(path.relative_to(self.root))
            data = self._load(path)
            if isinstance(data, dict):
                self._read_sample_set(data, where)
                continue
            for number, item in enumerate(data if isinstance(data, list) else [], 1):
                label = f"{where}, sample {number}"
                if isinstance(item, dict) and "replay" in item:
                    from tune import replay
                    why = replay.check(item, label)
                    if why:
                        self.problems.append(why)
                    else:
                        self.replays[item["replay"]].append(item)
                    continue
                if isinstance(item, dict) and item.get("rule_file"):
                    expect = item.get("expect") or {}
                    if "line" not in item or "rule" not in expect or "level" not in expect:
                        self.problems.append(f"{label}: a sample for a rule file needs line and expect with rule and level")
                        continue
                    self.rule_samples.append({"rule_file": str(item["rule_file"]), "kind": "neighbor", "line": str(item["line"]),
                                              "expect": {**expect, "via": "logtest"}, "note": str(item.get("note") or ""),
                                              "where": label})
                    continue
                sample = self._sample(item, label)
                if not sample:
                    continue
                owners = [l for l in by_slug.get(str(item.get("lesson")), [])
                          if not item.get("detector") or l["detector"] == item["detector"]]
                if len(owners) != 1:
                    self.problems.append(f"{label}: names the lesson {item.get('lesson')!r}, which "
                                         + ("is not in lessons/" if not owners else "exists for more than one detector; add detector"))
                    continue
                owners[0]["samples"].append(sample)

    def _read_sample_set(self, data: dict, where: str) -> None:
        """A set of samples for the folder's own Wazuh rule files: one object whose lists are named for
        what each line must do. Every entry names the rule and level exactly, so `kind` is only a note."""
        unknown = sorted(k for k, v in data.items() if isinstance(v, list) and k not in SET_PARTS)
        if unknown:
            self.problems.append(f"{where}: a set of samples holds {', '.join(SET_PARTS)}; it also holds {', '.join(unknown)}")
        rule_file = str(data.get("rule_file") or "")
        for part in SET_PARTS:
            for number, item in enumerate(data.get(part) or [], 1):
                label = f"{where}, {part} {number}"
                if not isinstance(item, dict):
                    self.problems.append(f"{label}: is not a set of fields")
                    continue
                note = str(item.get("name") or item.get("note") or "")
                silent = part == "silent"
                if not silent and not (str(item.get("rule", "")).isdigit() and str(item.get("level", "")).isdigit()):
                    self.problems.append(f"{label}: needs the rule and the level it must reach")
                    continue
                expect: dict = {"rule": "none", "level": 0} if silent else {"rule": str(item["rule"]), "level": int(item["level"])}
                if part == "syscheck":
                    if not all(k in item for k in ("agent", "sid", "file", "changed_attributes")):
                        self.problems.append(f"{label}: a file-integrity event needs agent, sid, file and changed_attributes")
                        continue
                    line = json.dumps({"sid": item["sid"], "agent": item["agent"], "file": item["file"],
                                       "changed_attributes": item["changed_attributes"], "size_before": item.get("size_before")})
                    expect["via"] = "syscheck"
                elif part == "rootcheck":
                    if "agent" not in item or "full_log" not in item:
                        self.problems.append(f"{label}: a rootcheck event needs agent and full_log")
                        continue
                    line = str(item["full_log"])
                    expect.update({"via": "rootcheck", "agent": item["agent"], "sid": item.get("sid", 510)})
                else:
                    if not isinstance(item.get("line"), str):
                        self.problems.append(f"{label}: needs line")
                        continue
                    line = item["line"]
                    expect["via"] = "logtest"
                sample = {"rule_file": rule_file, "kind": "neighbor", "line": line, "expect": expect, "note": note, "where": label}
                if part == "bursts":
                    count = item.get("count")
                    if not isinstance(count, int) or not 2 <= count <= 5000:
                        self.problems.append(f"{label}: a burst needs count, from 2 to 5000")
                        continue
                    # The same line `count` times in one session of the tester. The last must reach the
                    # rule, and the one before it must not: the rule fires on its count, not one short.
                    sample["burst"] = True
                    lead = {**sample, "expect": {"via": "logtest", "any": True}}
                    short = {**sample, "expect": {"via": "logtest", "not_rule": str(item["rule"])}}
                    self.rule_samples += [lead] * (count - 2) + [short]
                self.rule_samples.append(sample)

    def _read_rules(self) -> None:
        wanted = {"falco": (".yaml", ".yml"), "wazuh": (".xml",), "crowdsec/scenarios": (".yaml", ".yml"),
                  "crowdsec/whitelists": (".yaml", ".yml"), "crowdsec/acquis": (".yaml", ".yml"),
                  "crowdsec/notifications": (".yaml", ".yml")}
        base = self.root / "rules"
        for folder, endings in wanted.items():
            for path in sorted((base / folder).iterdir()) if (base / folder).is_dir() else []:
                where = str(path.relative_to(self.root))
                if path.is_dir() or path.name.startswith("."):
                    continue
                if path.suffix not in endings or not FILE_NAME.fullmatch(path.name):
                    self.problems.append(f"{where}: a rule file here ends in {' or '.join(endings)} and has a plain name")
                    continue
                try:
                    self.rules[f"{folder}/{path.name}"] = path.read_text()
                except OSError as error:
                    self.problems.append(f"{where}: cannot be read: {error}")
        for path in sorted(base.rglob("*")) if base.is_dir() else []:
            relative = path.relative_to(base)
            if not path.is_file() or path.name.startswith(".") or any(str(relative.parent) == folder for folder in wanted):
                continue
            if str(relative) == "crowdsec/profiles.yaml":
                try:
                    self.rules["crowdsec/profiles.yaml"] = path.read_text()
                except OSError as error:
                    self.problems.append(f"rules/{relative}: cannot be read: {error}")
                continue
            if str(relative.parent) == "scan":
                # The scanner's own rules. They are not installed into a detector: the scan profile mounts
                # this folder and reads them itself, and leaves out, by name, any its engine cannot load.
                if path.suffix in (".yaml", ".yml") and FILE_NAME.fullmatch(path.name):
                    self.scan_rules.append(path.name)
                else:
                    self.problems.append(f"rules/{relative}: a rule file here ends in .yaml or .yml and has a plain name")
                continue
            self.problems.append(f"rules/{relative}: is not in rules/falco, rules/wazuh, rules/scan, or rules/crowdsec "
                                 "(scenarios, whitelists, acquis, notifications, profiles.yaml), so nothing reads it")
        self._check_notifiers()
        names = {name.split("/", 1)[1] for name in self.rules if name.startswith("wazuh/")}
        if self.rule_samples and not names:
            self.problems.append("samples/: there are samples for Wazuh rule files and no file in rules/wazuh/")
        for sample in self.rule_samples:
            if sample["rule_file"] and sample["rule_file"] not in names:
                self.problems.append(f"{sample['where']}: names the rule file {sample['rule_file']!r}, which is not in rules/wazuh/")

    def _check_notifiers(self) -> None:
        """A profile that names a notifier CrowdSec does not have stops the engine at its start. Ours is
        aegis_intake; any other must be one of the folder's own notifier files."""
        def documents(text: str) -> list[dict]:
            try:
                return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
            except yaml.YAMLError:
                return []                                   # the proof of the files says it does not parse
        own = {str(d.get("name")) for name, text in self.rules.items() if name.startswith("crowdsec/notifications/")
               for d in documents(text)}
        for profile in documents(self.rules.get("crowdsec/profiles.yaml", "")):
            for notifier in profile.get("notifications") or []:
                if notifier != OUR_NOTIFIER and notifier not in own:
                    self.problems.append(f"rules/crowdsec/profiles.yaml: the profile {profile.get('name')!r} names the notifier "
                                         f"{notifier!r}, which CrowdSec would not have: ours is {OUR_NOTIFIER!r}, and your own "
                                         "go in rules/crowdsec/notifications/")

    def _read_ladder(self) -> None:
        """The ladder reads its settings as KEY=VALUE lines and runs none of them (ladder/aegis-ladder).
        A line of any other form would be skipped in silence there, so it is named here."""
        path = self.root / "ladder.conf"
        if not path.is_file():
            return
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if line.strip() and not line.lstrip().startswith("#") and not re.fullmatch(r"[A-Z][A-Z0-9_]*=.*", line):
                self.problems.append(f"ladder.conf, line {number}: is not NAME=value, so the ladder would not read it")

    def _read_hooks(self) -> None:
        path = self.root / "hooks.yaml"
        if not path.is_file():
            return
        data = self._load(path)
        if data is None:
            return
        if not isinstance(data, dict) or set(data) - set(HOOK_EVENTS):
            self.problems.append(f"hooks.yaml: holds only the lists {' and '.join(HOOK_EVENTS)}")
            return
        for event in HOOK_EVENTS:
            for number, hook in enumerate(data.get(event) or [], 1):
                label = f"hooks.yaml, {event} {number}"
                if not isinstance(hook, dict) or set(hook) - {"name", "url", "secret_file", "timeout"}:
                    self.problems.append(f"{label}: a hook has name, url, secret_file and timeout, nothing else")
                elif not str(hook.get("url", "")).startswith(("https://", "http://")) or not hook.get("name"):
                    self.problems.append(f"{label}: needs a name and an http or https url")
                elif not str(hook.get("secret_file", "")).startswith("/"):
                    self.problems.append(f"{label}: needs secret_file, the path of the file that holds the signing "
                                         "secret (the secret itself never goes in this folder)")
                else:
                    self.hooks.setdefault(event, []).append({"name": str(hook["name"]), "url": str(hook["url"]),
                                                             "secret_file": str(hook["secret_file"]),
                                                             "timeout": int(hook.get("timeout") or 10)})

    # ---- what it adds to a rendered set ------------------------------------------------------
    def add_rules(self, rendered: dict[str, str], floors: dict[int, str] | None = None) -> dict[str, str]:
        """The rendered files with the consumer's rule files beside them, where each detector reads.
        `floors` are the Wazuh rule numbers of the floors, with their titles. A floor's number never
        moves, because the response ladder trips on it: a rule of theirs with a floor's number is the
        floor itself (a product that ran these rules before), so the floor stands in its place and
        their copy is left out. `stood_in` names each one, for the proof."""
        files = dict(rendered)
        self.stood_in = []
        groups = []
        for name, text in sorted(self.rules.items()):
            folder, base = name.rsplit("/", 1)
            stem = base.rsplit(".", 1)[0]
            if folder == "falco":
                files[f"falco/consumer_{stem}.yaml"] = text
            elif folder == "crowdsec/scenarios":
                files[f"crowdsec/scenarios/aegis-consumer-{stem}.yaml"] = text
            elif folder == "crowdsec/whitelists":
                files[f"crowdsec/parsers/s02-enrich/aegis-consumer-{stem}.yaml"] = text
            elif folder == "crowdsec/acquis":
                files[f"crowdsec/acquis.d/aegis-consumer-{stem}.yaml"] = text
            elif folder == "crowdsec/notifications":
                files[f"crowdsec/notifications/aegis-consumer-{stem}.yaml"] = text
            elif name == "crowdsec/profiles.yaml":
                files["crowdsec/profiles.yaml"] = text          # theirs, in place of the rendered profiles
                # The name the engine's start script looks for (deploy/images/aegis-rules.sh): only a
                # product's OWN profile is put in place of ours.
                files["crowdsec/aegis-consumer-profiles.yaml"] = text
            else:
                for number, title in sorted((floors or {}).items()):
                    text, cut = re.subn(rf'[ \t]*<rule\b[^>]*\bid="{number}"[^>]*>.*?</rule>[ \t]*\n?', "", text, flags=re.S)
                    if cut:
                        self.stood_in.append(f"rules/wazuh/{base} rule {number} is the floor \"{title}\"; the floor stands in its place")
                groups.append(f"<!-- From the consumer's own rules/wazuh/{base}. -->\n{text.strip()}\n")
        if groups and "wazuh/local_rules.xml" in files:
            files["wazuh/local_rules.xml"] = files["wazuh/local_rules.xml"].rstrip("\n") + "\n\n" + "\n".join(groups)
        return dict(sorted(files.items()))

    def wazuh_ids(self) -> set[int]:
        """Every rule id the folder's own Wazuh rule files use (a file that does not parse gives none)."""
        found: set[int] = set()
        for name, text in self.rules.items():
            if name.startswith("wazuh/"):
                found |= {int(n) for n in re.findall(r'<rule\b[^>]*\bid="(\d+)"', text)}
        return found

    def logtest_pairs(self) -> list[tuple[dict, dict]]:
        """Their rule files' samples, in the shape the Wazuh tester's pairs take."""
        return [self._pair(s) for s in self.rule_samples if s["expect"].get("via", "logtest") == "logtest"]

    def offline_pairs(self) -> list[tuple[dict, dict]]:
        """Their file-integrity and rootcheck samples, which the tester cannot take."""
        return [self._pair(s) for s in self.rule_samples if s["expect"].get("via", "logtest") != "logtest"]

    @staticmethod
    def _pair(sample: dict) -> tuple[dict, dict]:
        named = f"rules/wazuh/{sample['rule_file']}" if sample["rule_file"] else sample["where"]
        return {"slug": named, "detector": "wazuh", "rule_file": True}, sample

    def changes(self) -> list[str]:
        """Every change the folder's Falco files make to a rule, macro or list they do not define, by
        name. The proof prints them: an override is allowed, and it is never unseen."""
        from tune import prove
        parsed, defined, out = {}, set(), []
        for name, text in sorted(self.rules.items()):
            if name.startswith("falco/"):
                try:
                    parsed[name] = [i for i in (prove.load_falco(text) or []) if isinstance(i, dict)]
                except yaml.YAMLError:
                    continue
                defined |= {(k, str(i[k])) for i in parsed[name] for k in ("rule", "macro", "list")
                            if k in i and not i.get("append") and "override" not in i and ("condition" in i or "items" in i)}
        for name, items in parsed.items():
            for item in items:
                kind = next((k for k in ("rule", "macro", "list") if k in item), None)
                if kind and (item.get("append") or "override" in item) and (kind, str(item[kind])) not in defined:
                    out.append(f"rules/{name} changes the {kind} \"{item[kind]}\"")
        return out


# ---- the floors, for rule files ---------------------------------------------------------------
def _falco_items(text: str):
    from tune import prove
    data = prove.load_falco(text)
    if data is None:
        return []
    if not isinstance(data, list) or not all(isinstance(i, dict) for i in data):
        raise ValueError("a Falco rule file is a list of rules, macros and lists")
    return data


def check_rules(folder: Folder, lessons: list[dict], wazuh_ids: dict[str, int] | None = None) -> list[str]:
    """Every way a consumer's rule file would quiet, lower or switch off something it did not define."""
    out: list[str] = []
    # Falco: a file may define; it may not change a rule, macro or list defined elsewhere.
    defined: dict[str, set[str]] = {"rule": set(), "macro": set(), "list": set()}
    parsed: dict[str, list[dict]] = {}
    for name, text in sorted(folder.rules.items()):
        if not name.startswith("falco/"):
            continue
        try:
            parsed[name] = _falco_items(text)
        except (ValueError, yaml.YAMLError) as error:
            out.append(f"rules/{name}: does not parse: {str(error).splitlines()[0][:160]}")
            continue
        for item in parsed[name]:
            for kind in defined:
                if kind in item and not item.get("append") and "override" not in item and ("condition" in item or "items" in item):
                    defined[kind].add(str(item[kind]))
    for name, items in parsed.items():
        for item in items:
            kind = next((k for k in ("rule", "macro", "list") if k in item), None)
            if kind is None:
                continue
            mine = str(item[kind]) in defined[kind]
            # An appended condition or an override of a stock rule is allowed, and named in the proof
            # (Folder.changes). Switching a rule off is not: that is a lesson, with its reason.
            if kind == "rule" and item.get("enabled") is False and not mine:
                out.append(f"rules/{name}: switches off the rule \"{item['rule']}\". Switching a rule off is a lesson.")
    # Wazuh: ids in the consumer's range, nothing overwritten, and no child of a floor below the floor's level.
    # Our rules are tried before a consumer's (theirs are appended), so a child of a floor's PARENT
    # cannot win against the floor; only a child of the floor rule itself could lower what it raised.
    guarded = {str((wazuh_ids or {}).get(l["slug"])): l for l in lessons
               if l["detector"] == "wazuh" and l.get("floor") and (wazuh_ids or {}).get(l["slug"])}
    seen: dict[str, str] = {}
    for name, text in sorted(folder.rules.items()):
        if not name.startswith("wazuh/"):
            continue
        try:
            root = ET.fromstring(f"<root>{text}</root>")
        except ET.ParseError as error:
            out.append(f"rules/{name}: is not well-formed XML: {error}")
            continue
        if any(child.tag != "group" for child in root):
            out.append(f"rules/{name}: holds only <group> elements with <rule> elements inside")
        for rule in root.iter("rule"):
            rid = rule.get("id", "")
            level = int(rule.get("level", "0")) if rule.get("level", "0").isdigit() else 0
            if not rid.isdigit() or not CONSUMER_IDS[0] <= int(rid) <= CONSUMER_IDS[1]:
                out.append(f"rules/{name}: rule id {rid or '(none)'} is outside {CONSUMER_IDS[0]} to {CONSUMER_IDS[1]}, "
                           "the range Wazuh keeps for custom rules")
            elif rid in seen:
                out.append(f"rules/{name}: rule id {rid} is already used in rules/{seen[rid]}")
            else:
                seen[rid] = name
            if rule.get("overwrite") == "yes":
                out.append(f"rules/{name}: rule {rid} overwrites an existing rule. Changing a rule that exists is a lesson.")
            parents = {p for tag in ("if_sid", "if_matched_sid") for p in (rule.findtext(tag) or "").replace(" ", "").split(",") if p}
            for parent in sorted(parents & set(guarded)):
                floor = guarded[parent]
                if level < int(floor["action"].get("level") or 13):
                    out.append(f"rules/{name}: rule {rid} is a child of rule {parent} at level {level}, which would quiet "
                               f"what the floor \"{floor['title']}\" guards. A floor decides when the response ladder "
                               "trips, so nothing may hide its trigger.")
    # CrowdSec: a scenario only. Anything that trusts is a lesson.
    for name, text in sorted(folder.rules.items()):
        if not name.startswith("crowdsec/"):
            continue
        try:
            docs = [d for d in yaml.safe_load_all(text) if d is not None]
        except yaml.YAMLError as error:
            out.append(f"rules/{name}: does not parse: {str(error).splitlines()[0][:160]}")
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                out.append(f"rules/{name}: is not a set of fields")
            elif name.startswith("crowdsec/scenarios/"):
                if not doc.get("name") or not doc.get("type"):
                    out.append(f"rules/{name}: a scenario needs a name and a type")
                elif "whitelist" in doc:
                    out.append(f"rules/{name}: trusts requests (a whitelist). A whitelist goes in rules/crowdsec/whitelists/.")
            elif name.startswith("crowdsec/whitelists/"):
                if not (doc.get("name") and doc.get("filter") and isinstance(doc.get("whitelist"), dict)):
                    out.append(f"rules/{name}: a whitelist needs a name, a filter and a whitelist")
            elif name == "crowdsec/profiles.yaml":
                if not (doc.get("name") and doc.get("decisions")):
                    out.append(f"rules/{name}: a profile needs a name and decisions")
            elif name.startswith("crowdsec/acquis/"):
                if not (doc.get("labels") or doc.get("source")):
                    out.append(f"rules/{name}: an acquisition needs a source or labels")
    return out


def floor_check(folder: Folder, lessons: list[dict], wazuh_ids: dict[str, int] | None = None) -> dict:
    problems = folder.problems + check_rules(folder, lessons, wazuh_ids)
    return {"name": "floor:consumer-folder", "ok": not problems,
            "detail": " ".join(problems) if problems else
            f"The consumer's folder is well formed. Its {len(folder.rules)} rule files switch nothing off and touch no "
            "floor" + (f"; they change {len(folder.changes())} stock rules, macros or lists: " + "; ".join(folder.changes())
                       if folder.changes() else "") + ("; " + "; ".join(folder.stood_in) if folder.stood_in else "")
            + (f"; {len(folder.aside)} lessons of ours stand aside for their rules of the same number: " + ", ".join(folder.aside)
               if folder.aside else "")}


def starter_lessons() -> list[dict]:
    """The starter set, in the shape the script reads from the database: what a folder is proved beside
    when there is no database (the consumer's own pipeline)."""
    import copy

    from tune import seed_data
    lessons = []
    for detector, rows in seed_data.LESSONS.items():
        for row in rows:
            lesson = copy.deepcopy(row)
            lesson.update({"detector": detector, "enabled": True, "floor": row.get("floor", False),
                           "id": f"{detector}:{row['slug']}", "origin": "starter"})
            lessons.append(lesson)
    return lessons


def taken_slugs(folder: Folder, others: list[dict]) -> list[str]:
    """A consumer lesson may not take the slug of a lesson that is not theirs."""
    theirs = {(l["detector"], l["slug"]) for l in others if l.get("origin") != "consumer"}
    return [f"{l['file']}: the slug {l['slug']} belongs to a {l['detector']} lesson that is not from this folder; choose another"
            for l in folder.lessons if (l["detector"], l["slug"]) in theirs]


# ---- into the tables ---------------------------------------------------------------------------
def sync(conn, folder: Folder) -> dict:
    """Make the tables' consumer lessons equal the folder's, by slug, through the one database function
    the tuning script may call (aegis.sync_consumer_lessons: it touches only rows of origin 'consumer').
    Returns counts, and `refused`: slugs that belong to a lesson that is not the consumer's."""
    counts = {"written": 0, "removed": 0, "refused": []}
    with conn.cursor() as cur:
        for detector in DETECTORS:
            rows = [{k: l[k] for k in ("slug", "title", "kind", "match", "action", "reason", "seen_count", "seen_period",
                                       "enabled", "samples")} for l in folder.lessons if l["detector"] == detector]
            cur.execute("SELECT aegis.sync_consumer_lessons(%s, %s::jsonb)", (detector, json.dumps(rows)))
            answer = cur.fetchone()[0]
            answer = json.loads(answer) if isinstance(answer, str) else answer
            counts["written"] += answer["written"]
            counts["removed"] += answer["removed"]
            counts["refused"] += [f"{detector} {slug}" for slug in answer["refused"]]
    conn.commit()
    return counts
