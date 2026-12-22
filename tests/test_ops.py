"""aegis report, trace, drill attack and index (ops/aegis_ops.py), with Docker as a stand-in.

Three outcomes and not two, as the drill these came from: every detector answered (0); one was given
something to see and stayed silent (1); a probe could not be run, which proves nothing (2).
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ops import aegis_ops as ops  # noqa: E402

NOW = 1797764400.0
NOON = 1797768000.0   # 2026-12-20 12:00 UTC


class Docker:
    """Answers docker commands and keeps them. Each detector can be made to see, or to stay silent."""

    def __init__(self, wazuh=True, intake=True, told=True, falco=True, falco_forwarded=True, crowdsec=True,
                 running=("aegis-wazuh-manager", "aegis-falco", "aegis-crowdsec", "aegis-intake"), run_code=0):
        self.calls, self.running, self.run_code = [], set(running), run_code
        self.see = {"wazuh": wazuh, "intake": intake, "told": told, "falco": falco, "forwarded": falco_forwarded, "crowdsec": crowdsec}

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        words = argv[1:]
        if words[0] == "inspect":
            return (0, "true\n") if words[-1] in self.running else (1, "no such container")
        if words[0] == "run":
            return self.run_code, "" if not self.run_code else "docker: no such image"
        if words[0] == "exec" and "alerts.json" in words[-1]:
            marker = words[words.index("-F") + 1]
            line = json.dumps({"rule": {"id": "100901", "level": 10}, "syscheck": {"path": f"/host/etc/{marker}"}})
            return (0, line) if self.see["wazuh"] else (1, "")
        if words[0] == "exec" and "grep" in words and words[-1].endswith("falco.json"):
            return (0, json.dumps({"rule": "Read sensitive file untrusted"})) if self.see["falco"] else (1, "")
        if words[0] == "logs" and words[-1] == "aegis-intake":
            lines = []
            tail = ": told, told ntfy" if self.see["told"] else ": recorded"
            if self.see["intake"]:
                lines.append("2026-12-20 08:37:58 aegis-intake took wazuh 100901 L10 from data" + tail)
            if self.see["forwarded"]:
                lines.append("2026-12-20 08:38:00 aegis-intake took falco Read sensitive file untrusted L10 from web" + tail)
            return 0, "\n".join(lines)
        if words[0] == "exec" and "decisions" in words and "list" in words:
            return (0, json.dumps([{"decisions": [{"value": ops.PROBE_ADDRESS}]}])) if self.see["crowdsec"] else (0, "null")
        return 0, ""

    def ran(self, *words):
        return [c for c in self.calls if all(w in c for w in words)]


class Clock:
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def stack(tmp_path, docker, **env):
    clock, said = Clock(), []
    watched = tmp_path / "etc"
    watched.mkdir(exist_ok=True)
    made = ops.Stack(env={"AEGIS_WATCHED_ETC": str(watched), "AEGIS_DRILL_WAIT": "30", **env}, run=docker, sleep=clock.sleep,
                     clock=clock, out=said.append)
    return made, said, watched


# ---- trace --------------------------------------------------------------------------------------------
def test_a_trace_follows_one_canary_file_from_the_detector_to_a_person_and_removes_it(tmp_path):
    docker = Docker()
    made, said, watched = stack(tmp_path, docker)
    assert ops.trace(made, "check-1") == 0
    assert not list(watched.iterdir()), "the canary is gone"
    text = "\n".join(said)
    assert "Wazuh rule 100901 named aegis-trace-check-1" in text and "told on: ntfy" in text
    assert docker.ran("grep", "-F", "aegis-trace-check-1"), "the manager was asked for this trace's own marker"


def test_a_detector_that_stays_silent_fails_the_trace_and_the_canary_is_still_removed(tmp_path):
    made, said, watched = stack(tmp_path, Docker(wazuh=False))
    assert ops.trace(made, "check-2") == 1
    assert "SILENT: Wazuh did not raise rule 100901" in "\n".join(said) and not list(watched.iterdir())


def test_an_alert_that_never_reaches_intake_fails_the_trace_and_says_where_it_stopped(tmp_path):
    """The first real run on 2026-12-20: Wazuh raised the alert, and the manager's integration dropped it."""
    made, said, _ = stack(tmp_path, Docker(intake=False))
    assert ops.trace(made, "check-3") == 1
    assert "intake          SILENT: the manager raised the alert and intake (aegis-intake) did not log taking it" in "\n".join(said)


def test_an_alert_intake_took_and_told_nobody_of_fails_the_trace(tmp_path):
    made, said, _ = stack(tmp_path, Docker(told=False))
    assert ops.trace(made, "check-4") == 1 and "NOBODY was told" in said[-1]


def test_a_trace_that_cannot_run_is_neither_a_pass_nor_a_failure(tmp_path):
    made, said, watched = stack(tmp_path, Docker(running=()))
    assert ops.trace(made, "check-5") == 2 and "is not running here" in "\n".join(said)
    made, said, _ = stack(tmp_path, Docker(), AEGIS_WATCHED_ETC=str(tmp_path / "absent"))
    assert ops.trace(made, "check-6") == 2 and "cannot create" in "\n".join(said)


@pytest.mark.parametrize("marker", ["a b", "../x", "x;rm", "x" * 61, "é"])
def test_a_marker_is_plain_characters_only_and_nothing_is_touched_otherwise(tmp_path, marker):
    docker = Docker()
    made, _, watched = stack(tmp_path, docker)
    assert ops.trace(made, marker) == 2 and not docker.calls and not list(watched.iterdir())


def test_the_canary_the_trace_leaves_is_the_one_the_starter_lesson_raises():
    from tune import seed_data
    lesson = next(row for row in seed_data.LESSONS["wazuh"] if row["slug"] == "detection-trace-canary")
    assert str(lesson["action"]["rule_id"]) == ops.TRACE_RULE and lesson["action"]["level"] >= 10
    assert lesson["action"]["cooldown"] > 0, "it tells a person, so the floor asks for a cooldown"
    import re
    assert re.search(lesson["match"]["pattern"], "/host/etc/aegis-trace-check-1")
    assert not re.search(lesson["match"]["pattern"], "/host/etc/aegis-tracer.conf")


# ---- drill attack -------------------------------------------------------------------------------------
def test_a_drill_in_which_every_detector_answers_passes_and_leaves_nothing(tmp_path):
    docker = Docker()
    made, said, watched = stack(tmp_path, docker, AEGIS_WEB_LOGS="web-logs-volume")
    assert ops.drill_attack(made) == 0 and said[-1] == "PASSED: every detector answered."
    assert not list(watched.iterdir())
    assert docker.ran("decisions", "delete", "--ip", ops.PROBE_ADDRESS), "the probe's ban is lifted"
    probe = docker.ran("run", "--rm", "alpine:3.20", "cat", "/etc/shadow")[0]
    assert probe[probe.index("--name") + 1].startswith("aegis-drill-")
    burst = docker.ran("web-logs-volume:/logs")[0]
    assert f"ADDRESS={ops.PROBE_ADDRESS}" in burst and "sleep 8" in burst[-1], "the log exists before the burst is written"
    assert ops.PROBE_ADDRESS.startswith("203.0.113."), "an address reserved for documentation"


@pytest.mark.parametrize("silent, says", [
    ({"falco": False}, "Falco said nothing about aegis-drill-"),
    ({"falco_forwarded": False}, "never took the event: nobody would be told"),
    ({"wazuh": False}, "Wazuh did not raise rule 100901"),
    ({"crowdsec": False}, "CrowdSec decided nothing"),
])
def test_one_silent_detector_fails_the_drill_by_name(tmp_path, silent, says):
    docker = Docker(**silent)
    made, said, watched = stack(tmp_path, docker, AEGIS_WEB_LOGS="web-logs-volume")
    assert ops.drill_attack(made) == 1
    assert says in "\n".join(said) and said[-1].startswith("FAILED: a detector was given something to see and stayed silent")
    assert not list(watched.iterdir())
    if "crowdsec" in silent:
        assert docker.ran("decisions", "delete"), "the cleanup runs on a failure too"


def test_a_probe_that_could_not_run_makes_the_drill_incomplete_never_passed(tmp_path):
    made, said, _ = stack(tmp_path, Docker())            # no AEGIS_WEB_LOGS: the web probe cannot be written
    assert ops.drill_attack(made) == 2 and said[-1].startswith("INCOMPLETE")
    assert "AEGIS_WEB_LOGS is not set" in "\n".join(said)
    made, said, _ = stack(tmp_path, Docker(run_code=125), AEGIS_WEB_LOGS="v")
    assert ops.drill_attack(made) == 2 and "the probe container did not start" in "\n".join(said)


def test_silent_outranks_could_not_run(tmp_path):
    made, said, _ = stack(tmp_path, Docker(wazuh=False))  # the web probe is also blocked
    assert ops.drill_attack(made) == 1 and said[-1].startswith("FAILED")


# ---- report -------------------------------------------------------------------------------------------
class Reads(Docker):
    """What each source holds, for the report."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        recent, old = "2026-12-20T07:00:00.000+0000", "2026-12-01T07:00:00.000+0000"
        self.alerts = [
            {"timestamp": recent, "rule": {"id": "100901", "level": 10, "description": "A detection trace"}},
            *[{"timestamp": recent, "rule": {"id": "19007", "level": 7, "description": f"Benchmark check {i}"}} for i in range(5)],
            {"timestamp": recent, "rule": {"id": "5501", "level": 3, "description": "Login session opened"}},
            {"timestamp": old, "rule": {"id": "100910", "level": 13, "description": "Too old to count"}},
        ]
        self.falco_events = [{"time": "2026-12-20T07:00:00.000000000Z", "rule": "Read sensitive file untrusted", "priority": "Warning"}] * 3 \
            + [{"time": "2026-12-01T07:00:00.000000000Z", "rule": "Old event", "priority": "Critical"}]
        self.intake_log = ["x aegis-intake took wazuh 100901 L10 from data: told, told ntfy", "x aegis-intake took falco R L10 from web: recorded",
                           "x aegis-intake hooks for trip on data: revoke-sessions ok", "x aegis-intake watch drift on data: 1 file differs",
                           "x aegis-intake rules refused on web: a changed file"]

    def __call__(self, argv, timeout):
        words = argv[1:]
        self.calls.append(argv)
        if words[0] == "inspect":
            return (0, "true\n") if words[-1] in self.running else (1, "")
        if words[0] == "exec" and "alerts.json" in words[-1]:
            return 0, "\n".join(json.dumps(a) for a in self.alerts)
        if words[0] == "exec" and words[2] == "cat":
            return (0, "\n".join(json.dumps(e) for e in self.falco_events)) if "aegis-falco" in self.running else (1, "no such container")
        if words[0] == "exec" and "alerts" in words:
            return 0, json.dumps([{"scenario": "crowdsecurity/http-probing", "source": {"value": "203.0.113.5"}},
                                  {"scenario": "crowdsecurity/http-probing", "source": {"value": "203.0.113.6"}}])
        if words[0] == "exec" and "decisions" in words:
            return 0, json.dumps([{"decisions": [{"value": "203.0.113.5"}]}])
        if words[0] == "logs":
            return 0, "\n".join(self.intake_log)
        return 0, ""


def test_the_report_says_in_plain_sentences_what_was_seen_stopped_and_told_and_changes_nothing(tmp_path):
    docker = Reads()
    made, said, _ = stack(tmp_path, docker)
    made.clock.now = NOON
    assert ops.report(made, 7) == 0
    text = "\n".join(said)
    assert "Wazuh raised 7 alerts: 1 at the level a person is told of, 5 worth a look, 1 only recorded." in text
    assert "    1  level 10  rule 100901: A detection trace" in text
    assert "    5  level  7  rule 19007: Benchmark check 0 (and 4 other descriptions)" in text, "one line per rule, never one per description"
    assert "Too old to count" not in text and "Old event" not in text
    assert "Falco raised 3 events" in text and "    3  Warning: Read sensitive file untrusted" in text
    assert "CrowdSec acted 2 times against 2 addresses." in text and "1 address is banned right now." in text
    assert "Intake took 2 alerts and told a person of 1." in text
    assert "The response ladder: 1 trip called the product's hooks." in text
    assert "A watch found: drift on data: 1 file differs" in text and "1 host refused the rules it was offered" in text
    assert said[-1] == "Every source was read."
    changing = [c for c in docker.calls if c[1] not in ("exec", "logs", "inspect") or {"delete", "add", "rm", "restart"} & set(c)]
    assert not changing, f"the report only reads: {changing}"


def test_a_source_the_report_could_not_read_is_named_and_the_report_does_not_pass(tmp_path):
    docker = Reads(running=("aegis-wazuh-manager", "aegis-intake"))     # no Falco, no CrowdSec here
    made, said, _ = stack(tmp_path, docker)
    made.clock.now = NOON
    assert ops.report(made, 7) == 2
    text = "\n".join(said)
    assert "COULD NOT BE READ (so nothing above speaks for these):" in text
    assert "  Falco's events (aegis-falco)" in text and "  CrowdSec (aegis-crowdsec)" in text
    assert "Every source was read." not in text


def test_alerts_taken_and_nobody_told_is_said_loudly(tmp_path):
    docker = Reads()
    docker.intake_log = ["x aegis-intake took wazuh 100901 L10 from data: recorded"]
    made, said, _ = stack(tmp_path, docker)
    made.clock.now = NOON
    ops.report(made, 7)
    assert "NOBODY was told of any of them" in "\n".join(said)


# ---- index --------------------------------------------------------------------------------------------
def test_index_up_starts_the_profiles_two_services_and_down_stops_them_and_keeps_their_data(tmp_path):
    docker = Docker()
    made, said, _ = stack(tmp_path, docker, AEGIS_COMPOSE="docker compose -f compose.yaml")
    assert ops.index(made, "up") == 0 and ops.index(made, "down") == 0
    up, down = docker.calls
    assert up == ["docker", "compose", "-f", "compose.yaml", "--profile", "index", "up", "-d", "wazuh-indexer", "wazuh-dashboard"]
    assert down[-3:] == ["stop", "wazuh-indexer", "wazuh-dashboard"] and not {"rm", "down", "-v"} & set(down), "the data is kept"
    assert "run `aegis index down` when you have looked" in said[0] and "Their data is kept" in said[1]
    server = yaml.safe_load((ROOT / "deploy/compose/aegisforge.server.yml").read_text())["services"]
    assert server["wazuh-indexer"]["profiles"] == server["wazuh-dashboard"]["profiles"] == ["index"]
    assert "ports" not in server["wazuh-indexer"], "the index itself is never published"


# ---- the command, and the wiring the drill found missing ----------------------------------------------
def test_the_aegis_command_reaches_each_of_the_four(tmp_path):
    help_text = subprocess.run([str(ROOT / "aegis"), "help"], capture_output=True, text=True).stdout
    for line in ("report [--days N]", "trace [MARKER]", "drill attack", "index up|down"):
        assert line in help_text
    bad = subprocess.run([str(ROOT / "aegis"), "trace", "bad marker"], capture_output=True, text=True)
    assert bad.returncode == 2 and "letters, digits" in bad.stdout
    assert subprocess.run([str(ROOT / "aegis"), "report", "--days", "0"], capture_output=True, text=True).returncode == 2
    assert subprocess.run([str(ROOT / "aegis"), "drill", "everything"], capture_output=True, text=True).returncode == 2
    planned = subprocess.run([str(ROOT / "aegis"), "drill", "block"], capture_output=True, text=True)
    assert planned.returncode == 3, "the drills that need the servers still say so"


def test_falcos_events_are_forwarded_to_intake_as_well_as_written_to_the_file():
    """Found by `aegis drill attack` on 2026-12-20: the one compose file wrote Falco's events to a file
    the Wazuh agent reads and forwarded them nowhere, and no Wazuh rule raises a Falco event, so a
    Falco event told nobody. The forwarder the role files had is back, beside the file."""
    services = yaml.safe_load((ROOT / "deploy/compose/aegisforge.yml").read_text())["services"]
    command = services["falco"]["command"]
    assert "http_output.enabled=true" in command and "http_output.url=http://falcosidekick:2801" in command
    assert "file_output.enabled=true" in command, "the file stays: a way was added, none replaced"
    sidekick = services["falcosidekick"]
    assert sidekick["profiles"] == services["falco"]["profiles"] == ["host"]
    assert sidekick["environment"]["WEBHOOK_ADDRESS"] == "${AEGIS_INTAKE_URL:-http://intake:8480}/v1/falco"
    assert "intake-token" in sidekick["entrypoint"][-1] and "Authorization:Bearer" in sidekick["entrypoint"][-1]
    assert "token" not in json.dumps(sidekick["environment"]).lower(), "the token is read from its file, never set in the environment here"
    assert sidekick["read_only"] is True and sidekick["cap_drop"] == ["ALL"]


def test_the_agents_own_container_is_quieted_by_a_starter_lesson_and_its_neighbors_still_alarm():
    """Found by `aegis report` on 2026-12-20: the agent runs in a container in the one compose
    application, and the host lesson did not name it."""
    from tune import seed_data
    lesson = next(row for row in seed_data.LESSONS["falco"] if row["slug"] == "security-agent-container-reads-protected-files")
    assert lesson["match"]["container"] == yaml.safe_load((ROOT / "deploy/compose/aegisforge.yml").read_text())["services"]["wazuh-agent"]["container_name"]
    kinds = [s["kind"] for s in lesson["samples"]]
    assert kinds.count("ours") >= 1 and kinds.count("neighbor") >= 2
    assert next(row for row in seed_data.LESSONS["falco"] if row["slug"] == "security-agent-reads-protected-files"), "the host lesson stays"


def test_crowdsecs_candidate_test_leaves_its_central_service_out():
    """Found on 2026-12-20: CrowdSec's own configuration test signs in to its central service, which
    answered 403 for an hour, and every candidate failed, so no lesson could be installed."""
    script = (ROOT / "deploy/images/aegis-rules.sh").read_text()
    test = script[script.index("test_crowdsec() {"):script.index("# ---- placing")]
    assert "-e '/online_client:/,/credentials_path:/d'" in test
    config = "api:\n  client:\n    credentials_path: /etc/crowdsec/local_api_credentials.yaml\n  server:\n    listen_uri: 0.0.0.0:8080\n" \
             "    online_client: # Central API credentials\n      credentials_path: /etc/crowdsec/online_api_credentials.yaml\n    enable: true\n"
    out = subprocess.run(["sed", "-e", "/online_client:/,/credentials_path:/d"], input=config, capture_output=True, text=True).stdout
    assert "online" not in out and "local_api_credentials.yaml" in out and "listen_uri" in out and "enable: true" in out
