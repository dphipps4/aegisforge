"""A consumer's own folder, mounted read-only at /config. Everything here is theirs and lives in
their repository; nothing in it is a secret.

    lessons/*.yaml             their lessons: a list of {detector, slug, title, kind, match, action, reason},
                               each with optional samples. Loaded into the tables with origin 'consumer',
                               by slug, so a lesson whose file is removed leaves the tables too.
    samples/*.json             more samples: a list of {lesson, kind: ours|neighbor, line, expect}, or for a
                               Wazuh rule file of theirs {rule_file, line, expect: {rule, level}}, or a
                               replay that runs a detector for real (tune/replay.py).
    rules/falco/*.yaml         their own Falco rules, macros and lists
    rules/wazuh/*.xml          their own Wazuh rules, ids 102000 to 109999
    rules/crowdsec/scenarios/*.yaml   their own CrowdSec scenarios
    rules/scan/*.yaml          their own rules for the scanner (semgrep's format); only the scanner reads them
    hooks.yaml                 what the response ladder calls on trip and on release

A rule file brings what is truly theirs. It may not quiet, lower or switch off anything it did not
define: that is tuning, and tuning goes through a lesson, which carries a reason, samples that are
replayed, and the floors. So the floors hold for rule files too (check_rules).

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
CONSUMER_IDS = (102000, 109999)      # Wazuh rule ids a consumer's own rule files may use
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
HOOK_EVENTS = ("trip", "release")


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
        if not self.root.is_dir():
            self.problems.append(f"{self.root} is not a folder")
            return
        self._read_lessons()
        self._read_samples()
        self._read_rules()
        self._read_hooks()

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

    def _read_rules(self) -> None:
        wanted = {"falco": (".yaml", ".yml"), "wazuh": (".xml",), "crowdsec/scenarios": (".yaml", ".yml")}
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
            if str(relative.parent) == "scan":
                # The scanner's own rules. They are not installed into a detector: the scan profile mounts
                # this folder and reads them itself, and leaves out, by name, any its engine cannot load.
                if path.suffix in (".yaml", ".yml") and FILE_NAME.fullmatch(path.name):
                    self.scan_rules.append(path.name)
                else:
                    self.problems.append(f"rules/{relative}: a rule file here ends in .yaml or .yml and has a plain name")
                continue
            self.problems.append(f"rules/{relative}: is not in rules/falco, rules/wazuh, rules/crowdsec/scenarios or rules/scan, so nothing reads it")
        names = {name.split("/", 1)[1] for name in self.rules if name.startswith("wazuh/")}
        for sample in self.rule_samples:
            if sample["rule_file"] not in names:
                self.problems.append(f"{sample['where']}: names the rule file {sample['rule_file']!r}, which is not in rules/wazuh/")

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
    def add_rules(self, rendered: dict[str, str]) -> dict[str, str]:
        """The rendered files with the consumer's rule files beside them, where each detector reads."""
        files = dict(rendered)
        groups = []
        for name, text in sorted(self.rules.items()):
            folder, base = name.rsplit("/", 1)
            stem = base.rsplit(".", 1)[0]
            if folder == "falco":
                files[f"falco/consumer_{stem}.yaml"] = text
            elif folder == "crowdsec/scenarios":
                files[f"crowdsec/scenarios/aegis-consumer-{stem}.yaml"] = text
            else:
                groups.append(f"<!-- From the consumer's own rules/wazuh/{base}. -->\n{text.strip()}\n")
        if groups and "wazuh/local_rules.xml" in files:
            files["wazuh/local_rules.xml"] = files["wazuh/local_rules.xml"].rstrip("\n") + "\n\n" + "\n".join(groups)
        return dict(sorted(files.items()))

    def logtest_pairs(self) -> list[tuple[dict, dict]]:
        """Their rule files' samples, in the shape the Wazuh tester's pairs take."""
        return [({"slug": f"rules/wazuh/{s['rule_file']}", "detector": "wazuh", "rule_file": True}, s) for s in self.rule_samples]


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
                if kind in item and not item.get("append") and "override" not in item:
                    defined[kind].add(str(item[kind]))
    for name, items in parsed.items():
        for item in items:
            kind = next((k for k in ("rule", "macro", "list") if k in item), None)
            if kind is None:
                continue
            mine = str(item[kind]) in defined[kind]
            if (item.get("append") or "override" in item) and not mine:
                out.append(f"rules/{name}: changes the {kind} \"{item[kind]}\", which this folder does not define. A rule "
                           "file adds rules; quieting one that exists is a lesson, with its reason and samples.")
            elif kind == "rule" and item.get("enabled") is False and set(item) <= {"rule", "enabled"}:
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
                           "the range kept for a consumer's own rules")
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
            if not isinstance(doc, dict) or not doc.get("name") or not doc.get("type"):
                out.append(f"rules/{name}: a scenario needs a name and a type")
            elif "whitelist" in doc:
                out.append(f"rules/{name}: trusts requests (a whitelist). Trust is a lesson, with its samples.")
    return out


def floor_check(folder: Folder, lessons: list[dict], wazuh_ids: dict[str, int] | None = None) -> dict:
    problems = folder.problems + check_rules(folder, lessons, wazuh_ids)
    return {"name": "floor:consumer-folder", "ok": not problems,
            "detail": " ".join(problems) if problems else
            f"The consumer's folder is well formed and its {len(folder.rules)} rule files quiet nothing they did not define"}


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
