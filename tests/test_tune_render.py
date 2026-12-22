"""The renderer: rows in, files out, the same bytes every time."""
import copy
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import ROOT, by_slug, lesson, seed_lessons  # noqa: E402

from tune import render  # noqa: E402

SAMPLES = Path(__file__).parent / "samples"


def test_the_same_lessons_give_the_same_bytes_in_any_order():
    rows = seed_lessons()
    first = render.render_all(rows)
    shuffled = list(reversed(rows))
    assert render.render_all(shuffled) == first
    assert render.render_all(copy.deepcopy(rows)) == first
    assert list(first) == sorted(first)


def test_the_committed_seed_sql_is_what_the_data_produces():
    done = subprocess.run([sys.executable, str(ROOT / "tune" / "build_seed.py"), "--check"])
    assert done.returncode == 0, "run python3 tune/build_seed.py and commit db/seed_tuning.sql"


def test_falco_output_matches_the_golden_file():
    text = render.render_all(seed_lessons())["falco/aegis_overrides.yaml"]
    assert text == (SAMPLES / "falco_overrides.golden.yaml").read_text()
    items = yaml.safe_load(text)
    macro = next(i for i in items if i.get("macro") == "user_known_remove_data_activities")
    for clause in ("container.name = host", "proc.name = shred", "proc.pname = bash", "user.name = root",
                   "proc.tty = 0", 'proc.cwd = "/opt/aegisforge"', 'proc.cmdline = "shred -n 1 -z -u .env"'):
        assert clause in macro["condition"], clause
    assert " or " not in macro["condition"], "one conjunction, no second way in"


def test_the_runtime_setup_exception_is_not_narrowed_by_parent():
    text = render.render_all(seed_lessons())["falco/aegis_overrides.yaml"]
    rule = next(i for i in yaml.safe_load(text) if i.get("rule") == "Drop and execute new binary in container")
    assert "runc" in rule["condition"] and 'endswith " init"' in rule["condition"]
    runtime_clause = rule["condition"].split("and not (container.name")[0]
    assert "pname" not in runtime_clause
    assert rule["override"] == {"condition": "append"}


def test_a_terminal_shell_is_critical():
    items = yaml.safe_load(render.render_all(seed_lessons())["falco/aegis_overrides.yaml"])
    shell = next(i for i in items if i.get("rule") == "Terminal shell in container")
    assert shell == {"rule": "Terminal shell in container", "priority": "CRITICAL", "override": {"priority": "replace"}}


def test_crowdsec_profiles_escalate_and_notify_wazuh():
    text = render.render_all(seed_lessons())["crowdsec/profiles.yaml"]
    assert text == (SAMPLES / "crowdsec_profiles.golden.yaml").read_text()
    first = next(yaml.safe_load_all(text))
    assert "'168h'" in first["duration_expr"] and "'24h'" in first["duration_expr"]
    assert first["notifications"] == ["wazuh_file"]


def test_the_notifier_writes_json_lines_for_wazuh():
    text = render.render_all(seed_lessons())["crowdsec/notifications/wazuh.yaml"]
    data = yaml.safe_load(text)
    assert data["type"] == "file" and data["log_path"].endswith("decisions.json")
    assert '"source":"crowdsec","event":"decision"' in data["format"]


def test_the_probe_trust_names_a_list_and_never_an_address():
    files = render.render_all(seed_lessons(), {"address_lists": {"betterstack-probes": {"url": "https://uptime.example/ips.txt"}}})
    text = files["crowdsec/parsers/s02-enrich/aegis-uptime-monitor-login-probe-is-trusted.yaml"]
    doc = yaml.safe_load(text)
    assert "File('betterstack-probes.txt')" in doc["whitelist"]["expression"][0]
    assert doc["data"] == [{"source_url": "https://uptime.example/ips.txt", "dest_file": "betterstack-probes.txt",
                            "type": "string"}]
    assert not re.search(r"\d+\.\d+\.\d+\.\d+", text)


def test_wazuh_rules_are_valid_xml_in_the_reserved_range_with_unique_ids():
    xml = render.render_all(seed_lessons())["wazuh/local_rules.xml"]
    rules = list(ET.fromstring(f"<root>{xml}</root>").iter("rule"))
    ids = [int(r.get("id")) for r in rules]
    assert len(ids) == len(set(ids)) == 26
    assert all(100900 <= i <= 101999 for i in ids)


def test_quiet_rules_precede_the_siblings_they_must_win_against():
    xml = render.render_all(seed_lessons())["wazuh/local_rules.xml"]
    order = [int(r.get("id")) for r in ET.fromstring(f"<root>{xml}</root>").iter("rule")]
    assert order.index(101003) < order.index(101004) < order.index(101005)
    assert order.index(100995) < order.index(100920) < order.index(100910)
    assert order.index(100930) < order.index(100931) and order.index(100990) < order.index(100991)


def test_the_surge_and_the_ssh_rule_carry_their_numbers():
    xml = render.render_all(seed_lessons())["wazuh/local_rules.xml"]
    rules = {r.get("id"): r for r in ET.fromstring(f"<root>{xml}</root>").iter("rule")}
    surge = rules["100931"]
    assert (surge.get("level"), surge.get("frequency"), surge.get("timeframe"), surge.get("ignore")) == (
        "10", "30", "600", "1800")
    assert surge.findtext("if_matched_sid") == "100930"
    assert rules["100932"].find("field").text == "ssh"
    assert rules["100932"].findtext("if_sid") == "100930"


def test_the_active_response_is_bound_to_the_floors_and_only_them():
    fragment = render.render_all(seed_lessons())["wazuh/ossec_fragment.xml"]
    assert "<rules_id>100910,100911</rules_id>" in fragment
    rows = seed_lessons()
    by_slug(rows, "web-host-critical-files-changed")["floor"] = False
    assert "100920" not in render.render_all(rows)["wazuh/ossec_fragment.xml"]


def test_the_fragment_and_the_managers_own_settings_declare_the_same_active_response():
    # Nothing loads the fragment: the manager reads deploy/config/wazuh/ossec.conf, baked into its
    # image. So the two must agree, and the executable must be the one the installer really puts
    # on the data server, or a floor rule would fire and trip nothing.
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]

    def declared(xml: str) -> tuple:
        tree = ET.fromstring(f"<root>{xml}</root>")
        command = next(c for c in tree.iter("command") if c.findtext("name") == "aegis-ladder")
        response = next(a for a in tree.iter("active-response") if a.findtext("command") == "aegis-ladder")
        return (command.findtext("executable"), command.findtext("timeout_allowed"),
                response.findtext("location"), response.findtext("rules_id"))

    fragment = declared(render.render_all(seed_lessons())["wazuh/ossec_fragment.xml"])
    assert fragment == declared((root / "deploy/config/wazuh/ossec.conf").read_text())
    assert f"/var/ossec/active-response/bin/{fragment[0]} " in (root / "deploy/install/agent.remote.sh").read_text()


def test_roles_become_host_names_only_through_the_settings():
    settings = {"hosts": {"data": "db-1", "web": "site-1"}}
    xml = render.render_all(seed_lessons(), settings)["wazuh/local_rules.xml"]
    assert "<hostname>^db-1$</hostname>" in xml and "<hostname>^site-1$</hostname>" in xml
    assert "<hostname>^data$</hostname>" not in xml


def test_a_disabled_lesson_renders_nothing_and_a_new_lesson_gets_a_stable_id_in_range():
    rows = seed_lessons()
    by_slug(rows, "root-systemd-user-session-closed")["enabled"] = False
    assert "101001" not in render.render_all(rows)["wazuh/local_rules.xml"]
    fresh = lesson("wazuh", "my-new-one", "quiet", {"parent_rule": "5502", "text": "x"}, {"do": "quiet"})
    first = render.wazuh_rule_ids(rows + [fresh])["my-new-one"]
    assert first == render.wazuh_rule_ids(rows + [fresh])["my-new-one"]
    assert 101100 <= first <= 101999
    assert first not in render.wazuh_rule_ids(rows).values()


def test_a_title_with_a_double_hyphen_cannot_break_the_xml_comment():
    fresh = lesson("wazuh", "dash", "quiet", {"parent_rule": "5502", "text": "x"}, {"do": "quiet"},
                   title="a -- b <c> & d")
    xml = render.render_wazuh([fresh])["wazuh/local_rules.xml"]
    ET.fromstring(f"<root>{xml}</root>")
