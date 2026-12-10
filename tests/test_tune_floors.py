"""Each floor refuses its bad case, and the starter set passes them all."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import by_slug, lesson, seed_lessons  # noqa: E402

from tune import floors  # noqa: E402

BOTH = [{"kind": "ours", "line": "a", "expect": {}, "note": ""}, {"kind": "neighbor", "line": "b", "expect": {}, "note": ""}]


def failing(rows):
    return {c["name"]: c["detail"] for c in floors.check_floors(rows) if not c["ok"]}


def test_the_starter_set_passes_every_floor():
    assert failing(seed_lessons()) == {}
    assert len(floors.check_floors(seed_lessons())) == len(floors.FLOORS) == 6


@pytest.mark.parametrize("match", [
    {"parent_rule": "5712", "srcip": "x"},
    {"parent_rule": "5712", "text": r"from 203.0.113.9 port"},
    {"path": "/x", "cidr": "any"},
    {"path": "/x", "source_ip": ["a"]},
    {"path": "/x", "path_in": ["/a", "198.51.100.0/24"]},
    {"parent_rule": "5712", "fields": {"note": "2001:db8::1"}},
    {"text": "<srcip>x</srcip>"},
])
def test_a_match_with_an_address_a_range_or_a_source_field_is_refused(match):
    bad = lesson("wazuh", "bad", "quiet", match, {"do": "quiet"}, BOTH)
    message = failing([bad])["floor:no-address-matches"]
    assert "Nothing is quieted by address" in message and "bad" in message


def test_only_a_named_managed_list_may_stand_for_addresses():
    ok = lesson("crowdsec", "ok", "trust", {"path": "/login", "address_list": "betterstack-probes"}, {"do": "trust"}, BOTH)
    assert "floor:no-address-matches" not in failing([ok])
    bad = lesson("crowdsec", "bad", "trust", {"path": "/login", "address_list": "198.51.100.7"}, {"do": "trust"}, BOTH)
    assert "plain name" in failing([bad])["floor:no-address-matches"]


@pytest.mark.parametrize("pattern,field", [
    (r"^/root/\.ssh/authorized_keys$", "file"),
    (r"^/root/", "file"),
    (r"^/mnt/aegis-data/vault/secrets/worker", "file"),
    (None, None),
])
def test_a_quiet_lesson_over_what_a_floor_guards_is_refused(pattern, field):
    match = {"parent_rule": "550", "server": "data"}
    if pattern:
        match.update({"field": field, "pattern": pattern})
    bad = lesson("wazuh", "hide-it", "quiet", match, {"do": "quiet", "level": 3}, BOTH)
    assert "floor decides when the response ladder trips" in failing(seed_lessons() + [bad])["floor:no-lesson-blinds-a-floor"]


def test_a_lesson_that_lowers_the_burst_floor_is_refused_but_another_server_may_differ():
    lower = lesson("wazuh", "less", "level", {"parent_rule": "5712", "server": "data"}, {"do": "level", "level": 5})
    assert "floor:no-lesson-blinds-a-floor" in failing(seed_lessons() + [lower])
    elsewhere = lesson("wazuh", "web-ssh", "quiet", {"parent_rule": "5712", "server": "web"}, {"do": "quiet"}, BOTH)
    assert "floor:no-lesson-blinds-a-floor" not in failing(seed_lessons() + [elsewhere])


def test_an_unrelated_quiet_lesson_beside_the_floors_is_fine():
    fine = lesson("wazuh", "tmp-files", "quiet", {"parent_rule": "550", "field": "file", "pattern": r"^/tmp/", "server": "data"},
                  {"do": "quiet"}, BOTH)
    assert failing(seed_lessons() + [fine]) == {}


@pytest.mark.parametrize("kind", ["quiet", "trust"])
@pytest.mark.parametrize("have,missing", [([], "both"), (BOTH[:1], "neighbor"), (BOTH[1:], "ours")])
def test_a_quiet_or_trust_lesson_needs_one_of_each_sample(kind, have, missing):
    row = lesson("falco", "x", kind, {"rule": "r", "proc": "p"}, {"do": "quiet"}, have)
    message = failing([row])["floor:both-samples"]
    assert "cannot be applied without" in message
    if missing != "both":
        assert ("that must stay quiet" in message) == (missing == "ours")
        assert ("that must still alarm" in message) == (missing == "neighbor")


def test_a_disabled_lesson_needs_no_samples_and_other_kinds_never_do():
    assert "floor:both-samples" not in failing([lesson("falco", "x", "quiet", {}, {"do": "quiet"}, enabled=False)])
    assert "floor:both-samples" not in failing([lesson("falco", "y", "level", {}, {"do": "priority"})])


@pytest.mark.parametrize("action,kind", [
    ({"do": "level", "level": 10}, "level"),
    ({"do": "level", "level": 13, "cooldown": 0}, "level"),
    ({"do": "threshold", "count": 5, "seconds": 60}, "threshold"),
])
def test_everything_that_tells_a_person_needs_a_cooldown(action, kind):
    row = lesson("wazuh", "pages", kind, {"parent_rule": "5712"}, action)
    assert "needs a cooldown" in failing([row])["floor:cooldown"]
    row["action"]["cooldown"] = 300
    assert "floor:cooldown" not in failing([row])


def test_a_level_below_ten_needs_no_cooldown():
    assert "floor:cooldown" not in failing([lesson("wazuh", "low", "level", {"parent_rule": "5712"}, {"do": "level", "level": 9})])


def test_rule_ids_must_be_unique_and_inside_the_reserved_range():
    a = lesson("wazuh", "a", "level", {"parent_rule": "1"}, {"do": "level", "level": 3, "rule_id": 101500})
    b = lesson("wazuh", "b", "level", {"parent_rule": "1"}, {"do": "level", "level": 3, "rule_id": 101500})
    assert "reuses rule id 101500" in failing([a, b])["floor:unique-rule-ids"]
    out = lesson("wazuh", "c", "level", {"parent_rule": "1"}, {"do": "level", "level": 3, "rule_id": 5712})
    assert "outside the reserved range" in failing([out])["floor:unique-rule-ids"]
    clash = lesson("wazuh", "d", "level", {"parent_rule": "1"}, {"do": "level", "level": 3, "rule_id": 100910})
    assert "floor:unique-rule-ids" in failing(seed_lessons() + [clash])


def test_a_floor_cannot_be_disabled_quieted_or_lowered():
    for change in ({"enabled": False}, {"action": {"do": "disable"}}, {"action": {"do": "level", "level": 5, "cooldown": 60}}):
        rows = seed_lessons()
        by_slug(rows, "floor-ssh-burst-from-inside-the-network").update(change)
        assert "cannot be" in failing(rows)["floor:floors-stay-on"], change


def test_each_floor_has_its_own_name_and_a_plain_sentence():
    names = [c["name"] for c in floors.check_floors(seed_lessons())]
    assert len(set(names)) == len(names)
    assert all(c["detail"].endswith(tuple("abcdefghijklmnopqrstuvwxyz")) for c in floors.check_floors(seed_lessons()))
