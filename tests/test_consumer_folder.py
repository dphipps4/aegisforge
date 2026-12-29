"""A consumer's own folder: its lessons, rule files, samples and hooks, and `prove DIR`."""
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tune import aegis_tune, consumer, render  # noqa: E402

EXAMPLE = ROOT / "examples" / "consumer-folder"


@pytest.fixture
def folder(tmp_path):
    shutil.copytree(EXAMPLE, tmp_path / "config")
    return tmp_path / "config"


def prove(path, capsys):
    code = aegis_tune.main(["prove", str(path)])
    return code, capsys.readouterr().out


def refusals(path):
    read = consumer.Folder(path)
    lessons = consumer.starter_lessons() + read.lessons
    return consumer.floor_check(read, lessons, render.wazuh_rule_ids(lessons))


def test_the_example_folder_is_proved(folder, capsys):
    code, out = prove(folder, capsys)
    assert code == 0 and "PROVED: 2 lessons, 3 rule files, 5 samples, 4 replays" in out and "FAILED" not in out


def test_a_quiet_lesson_that_hides_its_own_neighbor_fails_and_names_the_sample(folder, capsys):
    lessons = folder / "lessons/containers.yaml"
    lessons.write_text(lessons.read_text().replace(", proc_in: [report]", ""))    # now every program in the container
    code, out = prove(folder, capsys)
    assert code == 1 and "NOT PROVED" in out
    assert "falco.samples: report-job-reads-the-password-file: the look-alike is matched" in out


def test_a_trust_lesson_whose_look_alike_is_trusted_fails(folder, capsys):
    lessons = folder / "lessons/web.yaml"
    lessons.write_text(lessons.read_text().replace("path_prefix: /status/", "path_prefix: /status"))
    code, out = prove(folder, capsys)
    assert code == 1 and "status-page-polling-is-trusted: the look-alike is trusted" in out


def test_a_quiet_lesson_with_no_look_alike_is_refused(folder, capsys):
    (folder / "samples/containers.json").write_text("[]")
    code, out = prove(folder, capsys)
    assert code == 1 and "floor:both-samples" in out and "report-job-reads-the-password-file" in out


def test_a_rule_file_that_quiets_a_floor_rule_is_refused(folder, capsys):
    ids = render.wazuh_rule_ids(consumer.starter_lessons())
    floor = next(l for l in consumer.starter_lessons() if l["detector"] == "wazuh" and l.get("floor"))
    (folder / "rules/wazuh/quiet.xml").write_text(
        f'<group name="product,">\n  <rule id="102050" level="3">\n    <if_sid>{ids[floor["slug"]]}</if_sid>\n'
        '    <description>Ours, so quiet.</description>\n  </rule>\n</group>\n')
    code, out = prove(folder, capsys)
    assert code == 1 and "floor:consumer-folder" in out
    assert f"rule 102050 is a child of rule {ids[floor['slug']]} at level 3" in out and floor["title"] in out


@pytest.mark.parametrize("name, text, says", [
    ("wazuh/over.xml", '<group name="p,"><rule id="102060" level="3" overwrite="yes"><description>x</description></rule></group>',
     "overwrites an existing rule"),
    ("wazuh/far.xml", '<group name="p,"><rule id="99999" level="3"><description>x</description></rule></group>',
     "rule id 99999 is outside 100000 to 120000"),
    ("wazuh/again.xml", '<group name="p,"><rule id="102001" level="3"><description>x</description></rule></group>',
     "rule id 102001 is already used"),
    ("wazuh/broken.xml", "<group><rule id=", "is not well-formed XML"),
    ("falco/off.yaml", "- rule: Read sensitive file untrusted\n  enabled: false\n", "switches off the rule"),
    ("falco/off-by-override.yaml", "- rule: Read sensitive file untrusted\n  enabled: false\n  override: {enabled: replace}\n",
     "switches off the rule"),
    ("crowdsec/scenarios/trust.yaml", "name: product/trust\ntype: leaky\nwhitelist: {expression: ['true']}\n",
     "A whitelist goes in rules/crowdsec/whitelists/"),
    ("crowdsec/whitelists/bare.yaml", "name: product/trust\n", "a whitelist needs a name, a filter and a whitelist"),
    ("crowdsec/profiles.yaml", "name: mine\n", "a profile needs a name and decisions"),
    ("crowdsec/acquis/a.yaml", "poll: 1s\n", "an acquisition needs a source or labels"),
])
def test_a_rule_file_may_not_quiet_or_change_what_it_did_not_define(folder, name, text, says):
    (folder / "rules" / name).parent.mkdir(parents=True, exist_ok=True)
    (folder / "rules" / name).write_text(text)
    check = refusals(folder)
    assert not check["ok"] and says in check["detail"]


# ---- a product that ran detectors before it met AegisForge ------------------------------------
def test_a_rule_file_may_change_a_stock_falco_rule_and_the_proof_names_each_change(folder, capsys):
    (folder / "rules/falco/before.yaml").write_text(
        "- rule: Read sensitive file untrusted\n  condition: and not proc.name = \"report\"\n  override: {condition: append}\n"
        "- macro: user_known_remove_data_activities\n  condition: or proc.name = \"shredder\"\n  append: true\n")
    check = refusals(folder)
    assert check["ok"] and "change 2 stock rules, macros or lists" in check["detail"]
    code, out = prove(folder, capsys)
    assert code == 0 and 'NOTE  rules/falco/before.yaml changes the rule "Read sensitive file untrusted"' in out
    assert 'NOTE  rules/falco/before.yaml changes the macro "user_known_remove_data_activities"' in out


def test_a_products_own_rule_numbers_are_kept_and_our_lesson_of_the_same_number_stands_aside(folder, capsys):
    """Any number in Wazuh's custom range. A number is a rule's identity: theirs is that rule."""
    ours = next(l for l in consumer.starter_lessons() if l["detector"] == "wazuh" and not l.get("floor") and l["action"].get("rule_id"))
    number = ours["action"]["rule_id"]
    (folder / "rules/wazuh/before.xml").write_text(
        f'<group name="product,">\n  <rule id="{number}" level="3">\n    <if_sid>5710</if_sid>\n'
        '    <description>Ours since before.</description>\n  </rule>\n</group>\n')
    code, out = prove(folder, capsys)
    assert code == 0, out
    assert f"NOTE  our lesson {ours['slug']} ({number}) stands aside for your rule of the same number" in out
    render.TAKEN_IDS = {number}
    try:
        lessons = [l for l in consumer.starter_lessons() if not render.stands_aside(l)]
        assert ours["slug"] not in {l["slug"] for l in lessons}
        assert number not in render.wazuh_rule_ids(lessons).values()        # and no lesson without a number picks it
    finally:
        render.TAKEN_IDS = set()


def test_a_floor_keeps_its_number_and_stands_in_for_a_rule_of_theirs_that_carries_it(folder, capsys):
    floor = next(l for l in consumer.starter_lessons() if l["detector"] == "wazuh" and l.get("floor") and l["action"].get("rule_id"))
    number = floor["action"]["rule_id"]
    (folder / "rules/wazuh/before.xml").write_text(
        f'<group name="product,">\n  <rule id="{number}" level="3">\n    <if_sid>550</if_sid>\n'
        '    <description>Their copy, quieter.</description>\n  </rule>\n'
        '  <rule id="104000" level="3">\n    <if_sid>5710</if_sid>\n    <description>Kept.</description>\n  </rule>\n</group>\n')
    read = consumer.Folder(folder)
    files = read.add_rules({"wazuh/local_rules.xml": "<group name=\"aegis,\"></group>\n"}, {number: floor["title"]})
    assert "Their copy, quieter." not in files["wazuh/local_rules.xml"] and 'id="104000"' in files["wazuh/local_rules.xml"]
    assert read.stood_in == [f'rules/wazuh/before.xml rule {number} is the floor "{floor["title"]}"; the floor stands in its place']
    code, out = prove(folder, capsys)
    assert code == 0 and "the floor stands in its place" in out


SET = {
    "rule_file": "product.xml",
    "fires": [{"name": "reaches its rule", "line": "LINE-A", "rule": 102001, "level": 10}],
    "silent": [{"name": "no rule takes it", "line": "LINE-B"}],
    "bursts": [{"name": "the fifth", "line": "LINE-C", "count": 5, "rule": 102002, "level": 10}],
    "syscheck": [{"name": "a file", "agent": "data", "sid": 550, "file": "/x", "changed_attributes": "mtime", "rule": "550", "level": 7}],
    "rootcheck": [{"name": "a count", "agent": "data", "full_log": "Files hidden", "rule": "510", "level": 7}],
}


def test_a_set_of_samples_is_read_and_each_part_is_replayed_where_it_can_be(folder):
    import json
    (folder / "samples/set.json").write_text(json.dumps(SET))
    read = consumer.Folder(folder)
    assert not read.problems
    ours = [s for s in read.rule_samples if s["where"].startswith("samples/set.json")]
    by_part = {s["where"].split(", ")[1].split(" ")[0] for s in ours}
    assert by_part == {"fires", "silent", "bursts", "syscheck", "rootcheck"}
    silent = next(s for s in ours if ", silent " in s["where"])
    assert silent["expect"] == {"rule": "none", "level": 0, "via": "logtest"}
    burst = [s for s in ours if ", bursts " in s["where"]]
    assert len(burst) == 5 and [bool(s["expect"].get("any")) for s in burst] == [True, True, True, False, False]
    assert burst[3]["expect"]["not_rule"] == "102002" and burst[4]["expect"]["rule"] == "102002"
    # Bursts are replayed first, so no earlier line counts toward one; the offline parts never reach the tester.
    from tune import prove as proofs
    pairs = proofs.logtest_pairs([], read.logtest_pairs())
    assert [bool(s.get("burst")) for _, s in pairs][:5] == [True] * 5
    assert {s["expect"]["via"] for _, s in read.offline_pairs() if s["where"].startswith("samples/set.json")} == {"syscheck", "rootcheck"}


def test_a_burst_that_fires_one_line_short_and_a_silent_line_that_is_taken_both_fail():
    from tune import prove as proofs
    lesson = {"slug": "x"}
    short = {"kind": "neighbor", "expect": {"via": "logtest", "not_rule": "102002"}}
    assert "one line short" in proofs.judge_wazuh(lesson, short, "102002", 10, 0)
    assert proofs.judge_wazuh(lesson, short, "102001", 3, 0) is None
    silent = {"kind": "neighbor", "expect": {"rule": "none", "level": 0, "via": "logtest"}}
    assert proofs.judge_wazuh(lesson, silent, "none", 0, 0) is None
    assert "landed on rule 102001" in proofs.judge_wazuh(lesson, silent, "102001", 3, 0)


@pytest.mark.parametrize("change, says", [
    (lambda d: d.update(extra=[{"line": "x"}]), "it also holds extra"),
    (lambda d: d["fires"][0].pop("level"), "needs the rule and the level it must reach"),
    (lambda d: d["bursts"][0].update(count=1), "a burst needs count, from 2 to 5000"),
    (lambda d: d.update(rule_file="missing.xml"), "names the rule file 'missing.xml'"),
])
def test_a_malformed_set_of_samples_is_refused(folder, change, says):
    import copy
    import json
    data = copy.deepcopy(SET)
    change(data)
    (folder / "samples/set.json").write_text(json.dumps(data))
    assert any(says in p for p in consumer.Folder(folder).problems)


def test_crowdsec_whitelists_profiles_and_acquisition_files_have_a_place_and_are_carried(folder):
    (folder / "rules/crowdsec/whitelists").mkdir()
    (folder / "rules/crowdsec/acquis").mkdir()
    (folder / "rules/crowdsec/whitelists/monitor.yaml").write_text(
        "name: product/monitor\nfilter: \"evt.Meta.service == 'http'\"\nwhitelist: {reason: ours, expression: [\"evt.Meta.http_path == '/up'\"]}\n")
    (folder / "rules/crowdsec/profiles.yaml").write_text("name: mine\ndecisions: [{type: ban, duration: 4h}]\n")
    (folder / "rules/crowdsec/acquis/web.yaml").write_text("filenames: [/var/log/nginx/access.log]\nlabels: {type: nginx}\n")
    read = consumer.Folder(folder)
    assert not read.problems and refusals(folder)["ok"]
    (folder / "rules/crowdsec/whitelists/office.yaml").write_text(
        "name: product/office\nfilter: \"evt.Meta.service == 'http'\"\nwhitelist: {reason: ours, cidr: [203.0.113.0/24]}\n")
    read = consumer.Folder(folder)
    from tune import prove as proofs
    loads = proofs.prove_crowdsec_yaml(read.add_rules({}))          # a whitelist by range is a whitelist too
    assert loads["ok"], loads["detail"]
    files = read.add_rules({"crowdsec/profiles.yaml": "name: rendered\ndecisions: []\n"})
    assert files["crowdsec/profiles.yaml"].startswith("name: mine")
    assert "crowdsec/parsers/s02-enrich/aegis-consumer-monitor.yaml" in files and "crowdsec/acquis.d/aegis-consumer-web.yaml" in files
    # The engine's start script looks for the product's own profile under this name, never the rendered one.
    assert files["crowdsec/aegis-consumer-profiles.yaml"].startswith("name: mine")
    assert "crowdsec/aegis-consumer-profiles.yaml" not in consumer.Folder(folder.parent / "nothing").add_rules({"crowdsec/profiles.yaml": "x"})


def test_the_ladders_settings_are_name_value_lines_and_any_other_line_is_named(folder):
    (folder / "ladder.conf").write_text("# the data server\nSERVER=data\nKEEP_OPEN=10.0.0.2:5432 10.0.0.3:5432\n\n")
    assert not consumer.Folder(folder).problems
    (folder / "ladder.conf").write_text("SERVER=data\nexport PRIVATE_CIDR=10.0.0.0/16\n")
    assert consumer.Folder(folder).problems == ["ladder.conf, line 2: is not NAME=value, so the ladder would not read it"]


def test_a_profile_may_name_our_notifier_or_one_of_the_products_own_and_no_other(folder):
    profile = folder / "rules/crowdsec/profiles.yaml"
    profile.write_text("name: mine\ndecisions: [{type: ban, duration: 4h}]\nnotifications: [aegis_intake]\n")
    assert not consumer.Folder(folder).problems
    profile.write_text("name: mine\ndecisions: [{type: ban, duration: 4h}]\nnotifications: [wazuh_file]\n")
    problems = consumer.Folder(folder).problems
    assert len(problems) == 1 and "names the notifier 'wazuh_file'" in problems[0] and "rules/crowdsec/notifications/" in problems[0]
    (folder / "rules/crowdsec/notifications").mkdir()
    (folder / "rules/crowdsec/notifications/wazuh.yaml").write_text("type: file\nname: wazuh_file\nlog_path: /var/log/decisions.json\n")
    read = consumer.Folder(folder)
    assert not read.problems and refusals(folder)["ok"]
    assert "crowdsec/notifications/aegis-consumer-wazuh.yaml" in read.add_rules({})


def test_the_folders_own_settings_name_its_hosts_and_folders_and_the_rules_follow(folder, capsys):
    """The floors are written for a data server called data that keeps its data in /mnt/aegis-data. A
    product whose server and folder have other names says so once, in settings.yaml."""
    cfg = render.merged_settings({"hosts": {"data": "db-1"}, "data_dir": "/srv/data", "product_dir": "/opt/product"})
    theirs = render.localized(consumer.starter_lessons(), cfg)
    files = render.render_all(theirs, cfg)
    assert "/srv/data/vault/secrets" in files["wazuh/local_rules.xml"]
    everything = "".join(files.values()) + __import__("json").dumps(theirs)
    assert "/mnt/aegis-data" not in everything and "/opt/aegisforge" not in everything     # every detector, and the samples
    assert render.localized(consumer.starter_lessons(), None) == consumer.starter_lessons()
    assert "/mnt/aegis-data" in render.render_all(consumer.starter_lessons(), None)["wazuh/local_rules.xml"]
    import datetime
    dated = [{"origin": "starter", "reason": "under /opt/aegisforge", "updated_at": datetime.datetime(2026, 12, 22)}]
    assert render.localized(dated, cfg) == [{**dated[0], "reason": "under /opt/product"}]   # a row from the tables, dates and all
    mine = [{"origin": "consumer", "reason": "we keep /opt/aegisforge as a name"}]
    assert render.localized(mine, cfg) == mine                                             # a consumer's own words are theirs
    (folder / "settings.yaml").write_text("hosts: {data: db-1}\ndata_dir: /srv/data\nproduct_dir: /opt/product\n")
    code, out = prove(folder, capsys)
    assert code == 0, out


def test_the_resident_run_reads_the_folders_own_settings_as_prove_does(folder):
    """Box B of a product, 2026-12-29: `--once` took only `--settings`, so the folder's settings.yaml was
    read by `prove` and by nothing else, and the floor 100910 was written for a server called data."""
    assert aegis_tune.settings_file(None, str(folder)) is None                   # a folder with none: the defaults
    (folder / "settings.yaml").write_text("hosts: {data: db-1}\ndata_dir: /srv/data\n")
    own = aegis_tune.settings_file(None, str(folder))
    assert own == str(folder / "settings.yaml")
    assert aegis_tune.load_settings(own)["hosts"]["data"] == "db-1"
    assert aegis_tune.settings_file("/etc/named.yaml", str(folder)) == "/etc/named.yaml"   # a named file wins
    assert aegis_tune.settings_file(None, None) is None                          # no folder mounted
    source = Path(aegis_tune.__file__).read_text()
    main = source.split("def main(", 1)[1]
    assert "load_settings(settings_file(args.settings, config_dir))" in main and "load_settings(args.settings)" not in main


def test_a_rule_file_may_change_a_rule_it_defines_itself(folder):
    (folder / "rules/falco/more.yaml").write_text(
        "- rule: Ledger export tool outside its container\n  condition: and not proc.pname = \"cron\"\n  override: {condition: append}\n")
    assert refusals(folder)["ok"]


@pytest.mark.parametrize("change, says", [
    (lambda f: (f / "lessons/extra.yaml").write_text("- {detector: falco, slug: x1, title: T, kind: quiet, reason: R, floor: true}\n"),
     "lessons/extra.yaml, lesson 1: unknown fields floor"),
    (lambda f: (f / "lessons/extra.yaml").write_text("- {detector: falco, slug: x1, title: T, kind: quiet}\n"), "missing reason"),
    (lambda f: (f / "lessons/extra.yaml").write_text("- {detector: nmap, slug: x1, title: T, kind: quiet, reason: R}\n"), "detector must be one of"),
    (lambda f: (f / "lessons/extra.yaml").write_text("- detector: [\n"), "lessons/extra.yaml: cannot be read"),
    (lambda f: (f / "samples/extra.json").write_text('[{"lesson": "no-such", "kind": "ours", "line": "x"}]'), "which is not in lessons/"),
    (lambda f: (f / "samples/extra.json").write_text('[{"rule_file": "absent.xml", "line": "x", "expect": {"rule": "102001", "level": 8}}]'),
     "which is not in rules/wazuh/"),
    (lambda f: (f / "rules/wazuh/notes.txt").write_text("x"), "a rule file here ends in .xml"),
    (lambda f: ((f / "rules/crowdsec/parsers").mkdir(), (f / "rules/crowdsec/parsers/p.yaml").write_text("name: p\n")),
     "rules/crowdsec/parsers/p.yaml: is not in rules/falco, rules/wazuh, rules/scan, or rules/crowdsec"),
    (lambda f: (f / "hooks.yaml").write_text("trip:\n  - {name: a, url: 'https://x.example/y', secret: hunter2}\n"), "nothing else"),
    (lambda f: (f / "hooks.yaml").write_text("trip:\n  - {name: a, url: 'https://x.example/y'}\n"), "needs secret_file"),
    (lambda f: (f / "hooks.yaml").write_text("lockdown: []\n"), "holds only the lists trip and release"),
])
def test_a_malformed_folder_is_refused_and_says_which_file(folder, capsys, change, says):
    change(folder)
    code, out = prove(folder, capsys)
    assert code == 1 and "floor:consumer-folder" in out and says in out


def test_a_consumer_lesson_may_not_take_a_starter_lessons_slug(folder, capsys):
    taken = next(l for l in consumer.starter_lessons() if l["detector"] == "falco")["slug"]
    lessons = folder / "lessons/containers.yaml"
    lessons.write_text(lessons.read_text().replace("report-job-reads-the-password-file", taken))
    (folder / "samples/containers.json").write_text("[]")
    code, out = prove(folder, capsys)
    assert code == 1 and f"the slug {taken} belongs to a falco lesson that is not from this folder" in out


def test_rule_files_go_in_beside_the_rendered_ones_where_each_detector_reads(folder):
    read = consumer.Folder(folder)
    rendered = render.render_all(consumer.starter_lessons() + read.lessons)
    files = read.add_rules(rendered)
    assert files["falco/consumer_product.yaml"] == (folder / "rules/falco/product.yaml").read_text()
    assert files["crowdsec/scenarios/aegis-consumer-product.yaml"].startswith("type: leaky")
    assert 'rule id="102001"' in files["wazuh/local_rules.xml"] and files["wazuh/local_rules.xml"].startswith(rendered["wazuh/local_rules.xml"].rstrip())
    assert set(files) - set(rendered) == {"falco/consumer_product.yaml", "crowdsec/scenarios/aegis-consumer-product.yaml"}
    # Our rules come first in the file, so a consumer's rule never wins against one of ours on order.
    assert files["wazuh/local_rules.xml"].index('rule id="102001"') > files["wazuh/local_rules.xml"].rindex('name="aegis,')


def test_a_rule_files_sample_is_replayed_by_the_wazuh_tester_and_judged_by_its_rule_and_level(folder):
    from tune import prove as proofs
    read = consumer.Folder(folder)
    pairs = read.logtest_pairs()
    assert len(pairs) == 1 and pairs[0][1]["line"].endswith("rows=120000")
    lessons = consumer.starter_lessons()
    landed = "**Phase 1: x\n**Phase 3: Completed filtering (rules).\n       Rule id: '102001'\n       Level: '8'\n"
    assert proofs.judge_logtest("wazuh.logtest", landed, pairs, lessons, "here")["ok"] is True
    missed = landed.replace("'102001'", "'1002'").replace("'8'", "'2'")
    verdict = proofs.judge_logtest("wazuh.logtest", missed, pairs, lessons, "here")
    assert verdict["ok"] is False and "rules/wazuh/product.xml" in verdict["detail"] and "must still reach rule 102001 at level 8" in verdict["detail"]


def test_the_hooks_are_read_and_hold_no_secret(folder):
    read = consumer.Folder(folder)
    assert [h["name"] for h in read.hooks["trip"]] == ["revoke-sessions"] and read.hooks["release"][0]["timeout"] == 10
    assert all(set(h) == {"name", "url", "secret_file", "timeout"} for hooks in read.hooks.values() for h in hooks)


def test_a_folder_that_is_not_there_is_refused(tmp_path, capsys):
    code, out = prove(tmp_path / "absent", capsys)
    assert code == 1 and "is not a folder" in out


def test_the_falco_tester_checks_every_file_of_the_candidate():
    script = (ROOT / "deploy/images/aegis-rules.sh").read_text()
    assert 'for f in "$1"/falco/*.yaml' in script
