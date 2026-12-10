"""The floors. Code, not data: no lesson can change them, and the tuning script refuses to render
or install anything while one is broken.

Each floor is a function from the lessons to a list of plain-language refusals, one sentence each,
saying which lesson and what is wrong. check_floors returns one {"name", "ok", "detail"} per floor,
the same shape the run row stores for every check.
"""
from __future__ import annotations

import re
from typing import Callable

from tune import render

IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
ADDRESS_KEY = re.compile(r"(?:^|_)(?:ip|ips|cidr|range|subnet|network|address|addresses)$|srcip|dstip", re.I)
LIST_NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SAMPLE_KINDS = ("quiet", "trust")
LADDER_LEVEL = 13


def _label(lesson: dict) -> str:
    return f"\"{lesson['title']}\" ({lesson['slug']})"


def _live(lessons: list[dict]) -> list[dict]:
    return [l for l in lessons if l.get("enabled", True)]


def _walk(value, key=""):
    """Every (key, string) pair inside a match, so an address cannot hide in a nested list."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, k)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _walk(v, key)
    elif isinstance(value, str):
        yield key, value
    elif value is not None:
        yield key, str(value)


def address_in(match: dict) -> str | None:
    """A reason when the match names a network address, a range or a source-address field."""
    for key, text in _walk(match):
        if key == "address_list":
            if not LIST_NAME.match(text):
                return f"the managed list name \"{text}\" must be a plain name, not an address"
            continue
        if ADDRESS_KEY.search(key):
            return f"it has a field named \"{key}\", which is how an address is matched"
        if re.search(r"srcip|\$\(srcip\)|<srcip", text, re.I):
            return "it matches on a source address field"
        if IPV4.search(text):
            return f"it contains the address or range \"{IPV4.search(text).group(0)}\""
        if IPV6.search(text):
            return f"it contains the address \"{IPV6.search(text).group(0)}\""
    return None


def no_address_matches(lessons: list[dict]) -> list[str]:
    out = []
    for lesson in _live(lessons):
        why = address_in(lesson["match"])
        if why:
            out.append(f"{_label(lesson)} cannot be applied: {why}. Nothing is quieted by address; name the "
                       "program, the file or the path, or a managed address list by name.")
    return out


def _parents(lesson: dict, ids: dict[str, int]) -> set[str]:
    parents = {str(p) for p in render._as_list(lesson["match"].get("parent_rule"))}
    slug = lesson["match"].get("parent_slug")
    if slug in ids:
        parents.add(str(ids[slug]))
    return parents


def _literal_probes(pattern: str) -> list[str]:
    """Paths a floor's file pattern certainly covers, read from its literal alternatives."""
    probes = []
    for alt in pattern.split("|"):
        literal = alt.lstrip("^").replace("\\.", ".").replace("\\-", "-")
        if literal and not re.search(r"[\[\](){}*+?\\$]", literal):
            probes += [literal, literal.rstrip("/") + "/x", literal.rstrip("/") + "/authorized_keys"]
    return probes


def _prefixes(pattern: str) -> list[str]:
    """The literal start of each alternative, up to the first regex character."""
    out = []
    for alt in pattern.split("|"):
        found = re.match(r"\^?((?:[^\[\](){}*+?\\$|]|\\[.\-])+)", alt)
        if found:
            out.append(found.group(1).replace("\\.", ".").replace("\\-", "-"))
    return out


def _overlap(lesson_pattern: str, floor_pattern: str) -> bool:
    try:
        if any(re.search(lesson_pattern, p) for p in _literal_probes(floor_pattern)):
            return True
    except re.error:
        return True
    theirs = _prefixes(floor_pattern)
    return any(m.startswith(t) or t.startswith(m) for m in _prefixes(lesson_pattern) for t in theirs)


def _lowers(lesson: dict, floor: dict) -> bool:
    action = lesson["action"]
    return (action.get("do") in ("quiet", "disable", "trust") or lesson["kind"] in ("quiet", "trust")
            or render.wazuh_level(lesson) < render.wazuh_level(floor))


def _covers(lesson: dict, floor: dict, ids: dict[str, int]) -> bool:
    a, b = lesson["match"], floor["match"]
    if a.get("server") and b.get("server") and a["server"] != b["server"]:
        return False
    guarded = _parents(floor, ids) | {str(ids[floor["slug"]])}
    mine = _parents(lesson, ids)
    if mine and not (mine & guarded):
        return False
    if not mine and floor["match"].get("parent_rule"):
        return False
    pattern = b.get("pattern")
    if pattern and b.get("field") == "file":
        if a.get("field") != "file":
            return True   # no file test at all: it covers every file under the parent
        return _overlap(a["pattern"], pattern)
    return True


def no_lesson_blinds_a_floor(lessons: list[dict]) -> list[str]:
    ids = render.wazuh_rule_ids(lessons)
    floors = [l for l in _live(lessons) if l.get("floor") and l["detector"] == "wazuh"]
    out = []
    for lesson in _live(lessons):
        if lesson.get("floor") or lesson["detector"] != "wazuh":
            continue
        for floor in floors:
            if _lowers(lesson, floor) and _covers(lesson, floor, ids):
                out.append(f"{_label(lesson)} would quiet or lower what the floor \"{floor['title']}\" guards. A "
                           "floor decides when the response ladder trips, so no other lesson may hide its trigger.")
    return out


def quiet_lessons_have_both_samples(lessons: list[dict]) -> list[str]:
    out = []
    for lesson in _live(lessons):
        if lesson["kind"] not in SAMPLE_KINDS:
            continue
        kinds = {s["kind"] for s in lesson.get("samples", [])}
        missing = [name for name in ("ours", "neighbor") if name not in kinds]
        if missing:
            what = {"ours": "a real line of your own work that must stay quiet",
                    "neighbor": "a look-alike that must still alarm"}
            out.append(f"{_label(lesson)} cannot be applied without {' and '.join(what[m] for m in missing)}.")
    return out


def tells_a_person(lesson: dict) -> bool:
    action = lesson["action"]
    return (action.get("do") == "threshold" or lesson["kind"] == "threshold"
            or (isinstance(action.get("level"), (int, float)) and action["level"] >= 10))


def alerts_have_a_cooldown(lessons: list[dict]) -> list[str]:
    out = []
    for lesson in _live(lessons):
        if tells_a_person(lesson):
            try:
                cooldown = float(lesson["action"].get("cooldown", 0))
            except (TypeError, ValueError):
                cooldown = 0
            if cooldown <= 0:
                out.append(f"{_label(lesson)} tells a person, so it needs a cooldown: without one a single noisy "
                           "hour becomes a phone that gets muted.")
    return out


def rule_ids_are_unique(lessons: list[dict]) -> list[str]:
    out, seen = [], {}
    low, high = render.RESERVED_RANGE
    for lesson in _live(lessons):
        if lesson["detector"] != "wazuh" or "rule_id" not in lesson["action"]:
            continue
        try:
            number = int(lesson["action"]["rule_id"])
        except (TypeError, ValueError):
            out.append(f"{_label(lesson)} has a rule id that is not a number.")
            continue
        if not low <= number <= high:
            out.append(f"{_label(lesson)} uses rule id {number}, outside the reserved range {low} to {high}.")
        if number in seen:
            out.append(f"{_label(lesson)} reuses rule id {number}, already used by {_label(seen[number])}.")
        seen[number] = lesson
    return out


def floors_stay_on(lessons: list[dict]) -> list[str]:
    out = []
    for lesson in lessons:
        if not lesson.get("floor"):
            continue
        action = lesson["action"]
        if not lesson.get("enabled", True):
            out.append(f"{_label(lesson)} is a floor and cannot be switched off.")
        elif action.get("do") in ("disable", "quiet", "trust") or render.wazuh_level(lesson) < LADDER_LEVEL:
            out.append(f"{_label(lesson)} is a floor and cannot be quieted or lowered below level {LADDER_LEVEL}.")
    return out


FLOORS: list[tuple[str, str, Callable[[list[dict]], list[str]]]] = [
    ("floor:no-address-matches", "No lesson matches an address, a range or a source-address field",
     no_address_matches),
    ("floor:no-lesson-blinds-a-floor", "No lesson quiets, disables or lowers what a floor guards",
     no_lesson_blinds_a_floor),
    ("floor:both-samples", "Every quiet or trust lesson has a sample of ours and a neighbor",
     quiet_lessons_have_both_samples),
    ("floor:cooldown", "Everything that tells a person has a cooldown", alerts_have_a_cooldown),
    ("floor:unique-rule-ids", "Rule ids are unique and inside the reserved range", rule_ids_are_unique),
    ("floor:floors-stay-on", "A floor lesson cannot be disabled", floors_stay_on),
]


def check_floors(lessons: list[dict]) -> list[dict]:
    checks = []
    for name, sentence, fn in FLOORS:
        problems = fn(lessons)
        checks.append({"name": name, "ok": not problems,
                       "detail": " ".join(problems) if problems else sentence})
    return checks
