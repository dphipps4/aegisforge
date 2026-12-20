"""The proofs: each detector's own tool where it can run, and a plain statement where it cannot."""
import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import by_slug, docker_ok, lesson, seed_lessons  # noqa: E402

from tune import prove, render  # noqa: E402

CFG = render.merged_settings(None)
needs_docker = pytest.mark.skipif(not docker_ok(), reason="needs Docker for the pinned detector images")


def proofs(rows, **kw):
    return {c["name"]: c for c in prove.prove(render.render_all(rows), rows, None, **kw)}


def test_every_python_proof_passes_on_the_starter_set_and_docker_ones_say_they_did_not_run():
    got = proofs(seed_lessons(), docker=False)
    for name in ("wazuh.xml-wellformed", "wazuh.samples-offline", "falco.yaml-loads", "falco.samples",
                 "crowdsec.yaml-loads", "crowdsec.samples"):
        assert got[name]["ok"] is True, got[name]
    assert got["wazuh.logtest"]["ok"] is None and got["wazuh.logtest"]["result"] == "could not run"
    assert got["falco.load"]["ok"] is None


def test_the_crowdsec_checks_say_plainly_that_cscli_explain_was_not_run():
    got = proofs(seed_lessons(), docker=False)
    assert "cscli explain was not run" in got["crowdsec.samples"]["detail"]
    assert "cscli explain was not run" in got["crowdsec.yaml-loads"]["detail"]


def test_a_wazuh_lesson_that_would_hide_its_neighbor_fails_the_offline_replay():
    rows = seed_lessons()
    # drop the host test: the quiet rule now also swallows the "known_hosts touched" look-alikes on web
    by_slug(rows, "deploy-changed-any-other-file")["match"]["pattern"] = r"^/"
    del by_slug(rows, "deploy-changed-any-other-file")["match"]["server"]
    got = proofs(rows, docker=False)["wazuh.samples-offline"]
    assert got["ok"] is False and "look-alike landed on rule 101005" in got["detail"]


def test_a_wrong_expectation_in_an_own_line_fails():
    rows = seed_lessons()
    by_slug(rows, "known-hosts-touched-by-backup")["samples"][0]["expect"]["rule"] = "100920"
    got = proofs(rows, docker=False)["wazuh.samples-offline"]
    assert got["ok"] is False and "not on its quiet rule 100920" in got["detail"]


def test_a_falco_exception_that_matches_its_neighbor_fails():
    rows = seed_lessons()
    del by_slug(rows, "postgres-health-check")["match"]["container"]
    got = proofs(rows, docker=False)["falco.samples"]
    assert got["ok"] is False and "would hide it" in got["detail"]


def test_a_falco_exception_that_misses_our_own_event_fails():
    rows = seed_lessons()
    by_slug(rows, "deploy-wipes-old-settings-file")["match"]["cwd"] = "/somewhere/else"
    got = proofs(rows, docker=False)["falco.samples"]
    assert got["ok"] is False and "still alarm" in got["detail"]


def test_a_crowdsec_trust_that_is_too_wide_fails_and_one_that_misses_fails():
    rows = seed_lessons()
    by_slug(rows, "uptime-monitor-login-probe-is-trusted")["match"].pop("address_list")
    assert proofs(rows, docker=False)["crowdsec.samples"]["ok"] is False
    rows = seed_lessons()
    by_slug(rows, "browser-security-reports-accepted-are-trusted")["match"]["status"] = [200]
    assert "not trusted" in proofs(rows, docker=False)["crowdsec.samples"]["detail"]


def test_the_listed_probe_is_trusted_and_an_unlisted_address_is_not():
    match = {"path": "/login", "method": "POST", "address_list": "betterstack-probes"}
    lists = {"betterstack-probes": ["203.0.113.10"]}
    request = {"path": "/login", "method": "POST", "status": "400", "ip": "203.0.113.10"}
    assert render.crowdsec_request_trusted(match, request, lists)
    assert not render.crowdsec_request_trusted(match, {**request, "ip": "198.51.100.77"}, lists)
    assert not render.crowdsec_request_trusted(match, request, {})


def test_malformed_xml_fails_the_wellformed_check():
    assert prove.prove_wazuh_wellformed({"wazuh/local_rules.xml": "<rule>", "wazuh/ossec_fragment.xml": ""})["ok"] is False


def test_role_names_in_sample_lines_become_host_names_only_in_the_host_position():
    cfg = {"hosts": {"web": "site-1", "data": "db-1", "security": "sec-1"}}
    assert prove.role_to_host("2026-12-06T00:06:52+00:00 web systemd[1]: x web", cfg) == "2026-12-06T00:06:52+00:00 site-1 systemd[1]: x web"
    assert prove.role_to_host("ossec: File size reduced 'web'", cfg) == "ossec: File size reduced 'web'"


def test_the_logtest_output_is_read_one_verdict_per_line():
    out = ("**Phase 1: Completed pre-decoding.\n       Rule id: '101000'\n       Level: '2'\n"
           "**Phase 1: Completed pre-decoding.\n"
           "**Phase 1: Completed pre-decoding.\n       Rule id: '5108'\n       Level: '12'\n")
    assert prove.parse_logtest(out) == [("101000", 2), (None, None), ("5108", 12)]


def fake_logtest(verdicts):
    """A runner that answers like Docker would: info works, the run prints the given verdicts."""
    def run(argv, timeout):
        if argv[:2] == ["docker", "info"]:
            return 0, "27.0", ""
        return 0, "".join(f"**Phase 1: Completed pre-decoding.\n       Rule id: '{r}'\n       Level: '{l}'\n"
                          for r, l in verdicts), ""
    return run


def logtest_inputs():
    rows = [by_slug(seed_lessons(), "hotplug-exit-while-containers-are-recreated")]
    return render.render_all(rows), rows


def test_the_logtest_proof_passes_when_every_line_lands_where_it_must():
    files, rows = logtest_inputs()
    got = prove.prove_wazuh_logtest(files, rows, CFG, fake_logtest([("100996", 3), ("40704", 5), ("40704", 5)]))
    assert got["ok"] is True


def test_the_logtest_proof_fails_naming_the_lesson_when_a_neighbor_is_swallowed():
    files, rows = logtest_inputs()
    got = prove.prove_wazuh_logtest(files, rows, CFG, fake_logtest([("100996", 3), ("100996", 3), ("40704", 5)]))
    assert got["ok"] is False
    assert "hotplug-exit-while-containers-are-recreated (neighbor)" in got["detail"]


def test_the_logtest_proof_fails_when_the_tester_answers_fewer_lines():
    files, rows = logtest_inputs()
    assert prove.prove_wazuh_logtest(files, rows, CFG, fake_logtest([("100996", 3)]))["ok"] is False


def test_no_docker_is_could_not_run_and_never_a_pass():
    files, rows = logtest_inputs()
    got = prove.prove_wazuh_logtest(files, rows, CFG, lambda argv, t: (1, "", "Cannot connect"))
    assert got["ok"] is None and got["result"] == "could not run" and "Docker does not answer" in got["detail"]


def test_falco_exit_codes_mean_fail_or_could_not_run():
    def runner(code):
        return lambda argv, t: (0, "27", "") if argv[1] == "info" else (code, "", "Error: bad rule")
    files = {"falco/aegis_overrides.yaml": "[]\n"}
    assert prove.prove_falco_load(files, runner(1))["ok"] is False
    assert prove.prove_falco_load(files, runner(0))["ok"] is True
    assert prove.prove_falco_load(files, runner(125))["ok"] is None


# ---- the real tools, once -----------------------------------------------------------------------------


@needs_docker
def test_the_real_wazuh_tester_places_every_sample_on_the_starter_set():
    rows = seed_lessons()
    got = prove.prove_wazuh_logtest(render.render_all(rows), rows, CFG, prove.subprocess_runner, timeout=900)
    assert got["ok"] is True, got["detail"]


@needs_docker
def test_the_real_wazuh_tester_catches_a_quiet_rule_that_swallows_its_neighbor():
    rows = seed_lessons()
    broken = copy.deepcopy(by_slug(rows, "hotplug-exit-while-containers-are-recreated"))
    broken["match"].pop("match")      # now every failed unit is "hotplug noise"
    rows = [broken if l["slug"] == broken["slug"] else l for l in rows]
    got = prove.prove_wazuh_logtest(render.render_all(rows), rows, CFG, prove.subprocess_runner, timeout=900)
    assert got["ok"] is False and "hotplug-exit-while-containers-are-recreated (neighbor)" in got["detail"]


@needs_docker
def test_the_real_falco_loads_the_starter_overrides_and_refuses_a_bad_file():
    rows = seed_lessons()
    assert prove.prove_falco_load(render.render_all(rows), prove.subprocess_runner)["ok"] is True
    bad = {"falco/aegis_overrides.yaml": "- macro: user_known_remove_data_activities\n  condition: container.name = host and proc.nonsense = 1\n"}
    assert prove.prove_falco_load(bad, prove.subprocess_runner)["ok"] is False


# ---------------------------------------------------------------------------------------------
# The detectors prove a candidate themselves
# ---------------------------------------------------------------------------------------------
LOGTEST_OK = "".join(f"**Phase 1: Completed pre-decoding.\n       Rule id: '{r}'\n       Level: '{l}'\n"
                     for r, l in [("100996", 3), ("40704", 5), ("40704", 5)])


def standing_in(tmp_path, answers, names=("falco", "wazuh", "crowdsec"), wait=5):
    """A Detectors whose sleep is the detectors answering: each named in `answers` writes (exit, output)."""
    candidates, verdicts = tmp_path / "rules/candidate", tmp_path / "verdicts"
    seen = {}

    def answer(_seconds):
        for ready in candidates.glob("*/READY"):
            seen["candidate"] = ready.parent
            seen["files"] = sorted(p.relative_to(ready.parent).as_posix() for p in ready.parent.rglob("*") if p.is_file())
            folder = verdicts / ready.parent.name
            folder.mkdir(parents=True, exist_ok=True)
            for name, (code, out) in answers.items():
                (folder / f"{name}.out").write_text(out)
                (folder / f"{name}.rc").write_text(f"{code}\n")
                (folder / f"{name}.done").write_text("")
        clock["now"] += 1

    clock = {"now": 0.0}
    return prove.Detectors(candidates, verdicts, names, wait=wait, sleep=answer, clock=lambda: clock["now"]), seen


def by_the_detectors(tmp_path, answers, **kw):
    files, rows = logtest_inputs()
    detectors, seen = standing_in(tmp_path, answers, **kw)
    return {c["name"]: c for c in prove.prove(files, rows, None, detectors=detectors)}, seen, files


def test_every_detector_says_yes_and_each_proof_passes(tmp_path):
    got, seen, files = by_the_detectors(tmp_path, {"falco": (0, "Ok"), "wazuh": (0, LOGTEST_OK), "crowdsec": (0, "")})
    assert got["falco.load"]["ok"] is True and got["crowdsec.load"]["ok"] is True
    assert got["wazuh.logtest"]["ok"] is True and "inside the running manager" in got["wazuh.logtest"]["detail"]
    # The candidate is the rendered tree, the Wazuh sample lines, and READY.
    assert set(files) <= set(seen["files"]) and {"READY", "wazuh/samples.txt"} <= set(seen["files"])
    assert len((seen["candidate"] / "wazuh/samples.txt").read_text().splitlines()) == 3


def test_a_detector_that_refuses_fails_its_proof_in_its_own_words(tmp_path):
    got, _, _ = by_the_detectors(tmp_path, {"falco": (1, "LOAD_ERR_VALIDATE: no rule by that name"), "wazuh": (0, LOGTEST_OK),
                                           "crowdsec": (1, 'level=fatal msg="failed to compile node"')})
    assert got["falco.load"]["ok"] is False and "no rule by that name" in got["falco.load"]["detail"]
    assert got["crowdsec.load"]["ok"] is False and "failed to compile node" in got["crowdsec.load"]["detail"]
    assert got["wazuh.logtest"]["ok"] is True


def test_the_manager_refusing_the_rules_or_swallowing_a_neighbor_fails_the_wazuh_proof(tmp_path):
    refused, _, _ = by_the_detectors(tmp_path / "a", {"falco": (0, ""), "crowdsec": (0, ""),
                                                      "wazuh": (0, "wazuh-testrule: CRITICAL: (1220): Error loading the rules")})
    assert refused["wazuh.logtest"]["ok"] is False and "refused the rules" in refused["wazuh.logtest"]["detail"]
    swallowed = LOGTEST_OK.replace("'40704'", "'100996'", 1)
    hidden, _, _ = by_the_detectors(tmp_path / "b", {"falco": (0, ""), "crowdsec": (0, ""), "wazuh": (0, swallowed)})
    assert hidden["wazuh.logtest"]["ok"] is False and "hotplug-exit" in hidden["wazuh.logtest"]["detail"]


def test_a_detector_that_never_answers_is_could_not_run_and_never_a_pass(tmp_path):
    got, _, _ = by_the_detectors(tmp_path, {"falco": (0, "Ok")}, wait=3)
    assert got["falco.load"]["ok"] is True
    for name in ("wazuh.logtest", "crowdsec.load"):
        assert got[name]["ok"] is None and "gave no answer in 3 seconds" in got[name]["detail"]


def test_a_detector_not_asked_is_could_not_run(tmp_path):
    got, _, _ = by_the_detectors(tmp_path, {"falco": (0, "Ok")}, names=("falco",))
    assert got["falco.load"]["ok"] is True
    assert got["wazuh.logtest"]["ok"] is None and "not among the detectors asked" in got["wazuh.logtest"]["detail"]


def test_only_the_newest_candidate_is_kept(tmp_path):
    detectors, _ = standing_in(tmp_path, {})
    first = detectors.write_candidate({"falco/aegis_overrides.yaml": "[]\n"}, "")
    second = detectors.write_candidate({"falco/aegis_overrides.yaml": "[]\n"}, "")
    assert first != second
    assert [p.name for p in (tmp_path / "rules/candidate").iterdir()] == [second]
