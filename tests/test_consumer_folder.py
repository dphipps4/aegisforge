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
    ("wazuh/ours.xml", '<group name="p,"><rule id="100910" level="3"><description>x</description></rule></group>',
     "rule id 100910 is outside 102000 to 109999"),
    ("wazuh/again.xml", '<group name="p,"><rule id="102001" level="3"><description>x</description></rule></group>',
     "rule id 102001 is already used"),
    ("wazuh/broken.xml", "<group><rule id=", "is not well-formed XML"),
    ("falco/off.yaml", "- rule: Read sensitive file untrusted\n  enabled: false\n", "switches off the rule"),
    ("falco/except.yaml", "- rule: Read sensitive file untrusted\n  exceptions: [{name: mine, fields: [proc.name], comps: [=], values: [[cat]]}]\n"
                          "  override: {exceptions: append}\n", "changes the rule \"Read sensitive file untrusted\", which this folder does not define"),
    ("falco/macro.yaml", "- macro: user_known_read_sensitive_files_activities\n  condition: (always_true)\n  append: true\n",
     "changes the macro"),
    ("crowdsec/scenarios/trust.yaml", "name: product/trust\ntype: leaky\nwhitelist: {expression: ['true']}\n", "Trust is a lesson"),
])
def test_a_rule_file_may_not_quiet_or_change_what_it_did_not_define(folder, name, text, says):
    (folder / "rules" / name).write_text(text)
    check = refusals(folder)
    assert not check["ok"] and says in check["detail"]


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
     "rules/crowdsec/parsers/p.yaml: is not in rules/falco, rules/wazuh, rules/crowdsec/scenarios or rules/scan"),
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
