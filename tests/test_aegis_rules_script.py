"""The script inside each detector's container: it answers a candidate with the detector's own
tester and loads the live rules. Here each detector's program is a stand-in on the PATH."""
import os
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy/images/aegis-rules.sh"


@pytest.fixture
def box(tmp_path):
    """Folders for the rule volume, the verdict volume and each detector's own tree, and a PATH of stand-ins."""
    for folder in ("rules/candidate", "rules/falco", "rules/wazuh", "rules/crowdsec/parsers/s02-enrich", "rules/crowdsec/scenarios",
                   "verdicts", "bin", "ossec/bin", "ossec/etc/rules", "ossec/var/run", "crowdsec/parsers/s02-enrich", "crowdsec/scenarios"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "ossec/etc/ossec.conf").write_text("<ossec_config><ruleset><rule_dir>etc/rules</rule_dir></ruleset></ossec_config>\n")
    (tmp_path / "ossec/etc/rules/local_rules.xml").write_text("<!-- the image's own -->\n")
    (tmp_path / "crowdsec/config.yaml").write_text(f"config_dir: {tmp_path}/crowdsec/\ndb_path: /live/crowdsec.db\n")
    return tmp_path


def stand_in(box, where, name, body):
    path = box / where / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def run(box, *args, **env):
    full = {"PATH": f"{box}/bin:{os.environ['PATH']}", "AEGIS_RULES_DIR": str(box / "rules"), "AEGIS_VERDICTS_DIR": str(box / "verdicts"),
            "AEGIS_WAZUH_DIR": str(box / "ossec"), "AEGIS_CROWDSEC_DIR": str(box / "crowdsec"),
            "AEGIS_RULES_SCRATCH": str(box / "scratch"), "AEGIS_RULES_ONCE": "1", "AEGIS_FALCO_STOCK": "/stock.yaml", **env}
    return subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, env=full, timeout=60)


def candidate(box, name="c1", ready=True, **files):
    root = box / "rules/candidate" / name
    for path, text in {"falco/aegis_overrides.yaml": "[]\n", "wazuh/local_rules.xml": "<group name='c'/>\n", **files}.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    if ready:
        (root / "READY").write_text("")
    return root


def verdict(box, detector, name="c1"):
    folder = box / "verdicts" / name
    return int((folder / f"{detector}.rc").read_text()), (folder / f"{detector}.out").read_text(), (folder / f"{detector}.done").is_file()


def test_falco_answers_a_candidate_with_its_own_validator_stock_rules_first(box):
    stand_in(box, "bin", "falco", 'echo "validating $*"; [ "$(cat "$4")" = "[]" ]\n')
    root = candidate(box)
    assert run(box, "falco", "prove").returncode == 0
    code, out, done = verdict(box, "falco")
    assert (code, done) == (0, True) and out.strip() == f"validating -V /stock.yaml -V {root}/falco/aegis_overrides.yaml"
    # A refusal is its exit status and its own words.
    candidate(box, "c2", **{"falco/aegis_overrides.yaml": "- rule: No Such Rule\n"})
    run(box, "falco", "prove")
    assert verdict(box, "falco", "c2")[0] == 1


def test_a_candidate_is_answered_once_and_never_before_it_is_ready(box):
    stand_in(box, "bin", "falco", f'echo ran >> {box}/calls; exit 0\n')
    candidate(box, ready=False)
    run(box, "falco", "prove")
    assert not (box / "verdicts/c1").exists(), "a half-written candidate was read"
    (box / "rules/candidate/c1/READY").write_text("")
    run(box, "falco", "prove")
    run(box, "falco", "prove")
    assert (box / "calls").read_text().splitlines() == ["ran"]


def test_an_answer_whose_candidate_is_gone_is_removed(box):
    stand_in(box, "bin", "falco", "exit 0\n")
    (box / "verdicts/old").mkdir()
    (box / "verdicts/old/falco.done").write_text("")
    candidate(box)
    run(box, "falco", "prove")
    assert sorted(p.name for p in (box / "verdicts").iterdir()) == ["c1"]


def test_the_manager_tests_the_candidate_rules_and_leaves_the_live_ones_alone(box):
    # The stand-in tester prints which rule folder its settings name, then one block per sample line.
    stand_in(box, "ossec/bin", "wazuh-logtest-legacy",
             'grep -o "<rule_dir>[^<]*</rule_dir>" "$2"; cat "$(dirname "$2")/rules/local_rules.xml"\n'
             'while read -r line; do echo "**Phase 1: Completed pre-decoding."; echo "       Rule id: \'100996\'"; echo "       Level: \'3\'"; echo "noise"; done\n')
    candidate(box, **{"wazuh/samples.txt": "one\ntwo\n"})
    assert run(box, "wazuh", "prove").returncode == 0
    code, out, done = verdict(box, "wazuh")
    assert (code, done) == (0, True)
    assert out.count("**Phase 1") == 2 and out.count("Rule id: '100996'") == 2 and "noise" not in out
    assert (box / "ossec/etc/aegis-candidate/rules/local_rules.xml").read_text() == "<group name='c'/>\n"
    assert "<rule_dir>etc/aegis-candidate/rules</rule_dir>" in (box / "ossec/etc/aegis-candidate/ossec.conf").read_text()
    assert (box / "ossec/etc/rules/local_rules.xml").read_text() == "<!-- the image's own -->\n"
    assert "<rule_dir>etc/rules</rule_dir>" in (box / "ossec/etc/ossec.conf").read_text()


def test_the_manager_says_so_when_its_settings_cannot_be_pointed_at_the_candidate(box):
    (box / "ossec/etc/ossec.conf").write_text("<ossec_config><ruleset><rule_dir>somewhere/else</rule_dir></ruleset></ossec_config>\n")
    stand_in(box, "ossec/bin", "wazuh-logtest-legacy", "exit 0\n")
    candidate(box)
    run(box, "wazuh", "prove")
    code, out, _ = verdict(box, "wazuh")
    assert code == 1 and out.startswith("CRITICAL: aegis:")


def test_crowdsec_tests_a_copy_with_the_candidate_in_it_and_its_own_database_left_alone(box):
    stand_in(box, "bin", "crowdsec", f'cat "$3" > {box}/config-seen; ls "$(dirname "$3")/parsers/s02-enrich" > {box}/parsers-seen\n'
                                     'grep -q broken "$(dirname "$3")"/parsers/s02-enrich/* && { echo \'level=fatal msg="failed to compile"\'; exit 1; }\nexit 0\n')
    (box / "crowdsec/parsers/s02-enrich/aegis-retired.yaml").write_text("name: retired\n")
    (box / "crowdsec/parsers/s02-enrich/whitelists.yaml").write_text("name: stock\n")
    candidate(box, **{"crowdsec/parsers/s02-enrich/aegis-new.yaml": "name: new\n"})
    run(box, "crowdsec", "prove")
    assert verdict(box, "crowdsec")[0] == 0
    seen = (box / "config-seen").read_text()
    assert f"config_dir: {box}/scratch/" in seen and f"db_path: {box}/scratch/test.db" in seen
    # The copy held the stock parser and the candidate's, and not one of ours that is no longer rendered.
    assert (box / "parsers-seen").read_text().split() == ["aegis-new.yaml", "whitelists.yaml"]
    # Nothing live moved, and the copy is gone.
    assert sorted(p.name for p in (box / "crowdsec/parsers/s02-enrich").iterdir()) == ["aegis-retired.yaml", "whitelists.yaml"]
    assert not (box / "scratch").exists()
    candidate(box, "c2", **{"crowdsec/parsers/s02-enrich/aegis-bad.yaml": "broken\n"})
    run(box, "crowdsec", "prove")
    code, out, _ = verdict(box, "crowdsec", "c2")
    assert code == 1 and "failed to compile" in out


def test_place_puts_the_live_crowdsec_rules_in_and_takes_retired_ones_out(box):
    (box / "crowdsec/parsers/s02-enrich/aegis-retired.yaml").write_text("name: retired\n")
    (box / "crowdsec/parsers/s02-enrich/whitelists.yaml").write_text("name: stock\n")
    (box / "rules/crowdsec/parsers/s02-enrich/aegis-live.yaml").write_text("name: live\n")
    (box / "rules/crowdsec/scenarios/aegis-scenario.yaml").write_text("name: scenario\n")
    assert run(box, "crowdsec", "place").returncode == 0
    assert sorted(p.name for p in (box / "crowdsec/parsers/s02-enrich").iterdir()) == ["aegis-live.yaml", "whitelists.yaml"]
    assert (box / "crowdsec/scenarios/aegis-scenario.yaml").read_text() == "name: scenario\n"


def test_place_puts_a_products_own_acquisition_files_and_notifiers_in_and_takes_retired_ones_out(box):
    for part in ("acquis.d", "notifications"):
        (box / "rules/crowdsec" / part).mkdir()
        (box / "crowdsec" / part).mkdir()
        (box / "crowdsec" / part / "aegis-consumer-retired.yaml").write_text("retired\n")
        (box / "rules/crowdsec" / part / "aegis-consumer-mine.yaml").write_text(f"{part}: mine\n")
    (box / "crowdsec/notifications/intake.yaml").write_text("name: aegis_intake\n")       # the compose file's own
    assert run(box, "crowdsec", "place").returncode == 0
    assert [p.name for p in (box / "crowdsec/acquis.d").iterdir()] == ["aegis-consumer-mine.yaml"]
    assert sorted(p.name for p in (box / "crowdsec/notifications").iterdir()) == ["aegis-consumer-mine.yaml", "intake.yaml"]


def test_the_engine_gets_the_products_own_profiles_when_there_are_some_and_ours_otherwise(box):
    live = box / "crowdsec/profiles.yaml"
    (box / "crowdsec/aegis-default-profiles.yaml").write_text("name: ours\n")
    live.write_text("")                                         # what an earlier version's mount left behind
    assert run(box, "crowdsec", "place").returncode == 0
    assert live.read_text() == "name: ours\n"
    (box / "rules/crowdsec/aegis-consumer-profiles.yaml").write_text("name: theirs\n")
    run(box, "crowdsec", "place")
    assert live.read_text() == "name: theirs\n"
    (box / "rules/crowdsec/aegis-consumer-profiles.yaml").unlink()          # they took theirs out again
    run(box, "crowdsec", "place")
    assert live.read_text() == "name: ours\n"


def test_an_agent_keeps_the_profiles_its_image_came_with(box):
    (box / "crowdsec/profiles.yaml").write_text("name: the image's\n")
    run(box, "crowdsec", "place")
    assert (box / "crowdsec/profiles.yaml").read_text() == "name: the image's\n"


def test_a_changed_profile_or_acquisition_file_makes_crowdsec_read_its_rules_again(box):
    stand_in(box, "bin", "pidof", "echo 4242\n")
    stand_in(box, "bin", "kill", f'echo "$*" >> {box}/signals\n')
    script = SCRIPT.read_text()
    assert "kill -HUP" in script
    sums = []
    for path, text in (("scenarios/aegis-a.yaml", "a\n"), ("acquis.d/aegis-consumer-web.yaml", "b\n"),
                       ("notifications/aegis-consumer-file.yaml", "c\n"), ("aegis-consumer-profiles.yaml", "d\n")):
        (box / "rules/crowdsec" / path).parent.mkdir(parents=True, exist_ok=True)
        (box / "rules/crowdsec" / path).write_text(text)
        probe = subprocess.run(["sh", "-c", script.split("sum_of() {", 1)[1].split("\n}", 1)[0].split("\n", 1)[1]],
                               capture_output=True, text=True, env={"PATH": os.environ["PATH"], "rules": str(box / "rules")})
        sums.append(probe.stdout.strip())
    assert len(set(sums)) == 4, "a kind of file changed and the checksum did not, so CrowdSec would never be told"


def test_the_manager_loads_changed_rules_once_its_daemons_are_up_and_restarts_only_then(box):
    stand_in(box, "ossec/bin", "wazuh-control", f'echo "$1" >> {box}/control\n')
    (box / "rules/wazuh/local_rules.xml").write_text("<group name='live'/>\n")
    run(box, "wazuh", "load")
    assert not (box / "control").exists(), "the manager was restarted while it was still starting"
    (box / "ossec/var/run/wazuh-analysisd-12.pid").write_text("12\n")
    run(box, "wazuh", "load")
    assert (box / "ossec/etc/rules/local_rules.xml").read_text() == "<group name='live'/>\n"
    assert (box / "control").read_text().split() == ["restart"]
    run(box, "wazuh", "load")
    assert (box / "control").read_text().split() == ["restart"], "unchanged rules restarted the manager"


def test_the_script_uses_no_program_a_detector_image_lacks():
    # Measured in the three images, 2026-12-19: the Wazuh manager's has no cmp (and so no diff).
    # With it the loader restarted the manager on every pass.
    code = "\n".join(line.split("#")[0] for line in SCRIPT.read_text().splitlines())
    for absent in ("cmp", "diff"):
        assert not __import__("re").search(rf"(^|[\s;|&(]){absent}\s", code), f"the script calls {absent}"
