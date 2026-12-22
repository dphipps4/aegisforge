"""Replays: a burst through CrowdSec's own explain, an action under real Falco. Docker is a stand-in here;
the real images run the example folder in the last test here and in the consumer's own pipeline."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tune import consumer, prove, replay  # noqa: E402

BURST = {"replay": "crowdsec", "name": "a burst overflows", "type": "nginx", "repeat": 25,
         "line": '203.0.113.50 - - [x] "POST /login?try={n} HTTP/1.1" 401 0 "-" "x"', "expect": {"overflow": "product/login-burst"}}
POLLING = {"replay": "crowdsec", "name": "polling is quiet", "repeat": 80, "line": "GET /status/ready",
           "expect": {"quiet": True, "whitelisted": True}}
ALARM = {"replay": "falco", "name": "the tool elsewhere alarms", "container": {"name": "billing", "image": "alpine:3.20"},
         "command": ["sh", "-c", "/tmp/ledger-export"], "expect": {"rule": "Ledger export tool outside its container"}}
QUIET = {"replay": "falco", "name": "ordinary work is quiet", "container": {"name": "calm", "image": "alpine:3.20"},
         "command": ["ls", "/"], "expect": {"quiet": True}}
FILES = {"crowdsec/parsers/s02-enrich/aegis-status.yaml": "name: aegis/status\n", "crowdsec/scenarios/aegis-consumer-product.yaml": "name: product/login-burst\n",
         "falco/aegis_overrides.yaml": "[]\n", "falco/consumer_product.yaml": "[]\n", "wazuh/local_rules.xml": "<group/>\n"}


class Docker:
    """Answers docker commands from a table, and records them. `explain` maps a replay's number to cscli's output."""

    def __init__(self, explain=None, falco_logs="", hub=True, run_code=0, start_code=0):
        self.calls, self.explain, self.falco_logs = [], explain or {}, falco_logs
        self.hub, self.run_code, self.start_code = hub, run_code, start_code
        self.seen_replays = {}

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        words = argv[1:]
        if words[:1] == ["version"] or words[:1] == ["info"]:
            return 0, "27.0", ""
        if words[:2] == ["run", "-d"]:
            for i, word in enumerate(words):          # read what was mounted while it still exists
                if word == "-v" and words[i + 1].endswith(":/replays:ro"):
                    folder = Path(words[i + 1].split(":")[0])
                    self.seen_replays = {p.name: p.read_text() for p in folder.iterdir()}
            return self.start_code, "container-id" if not self.start_code else "no such image", ""
        if words[:1] == ["exec"] and "collections" in words:
            return 0, "crowdsecurity/nginx  ✔️  enabled" if self.hub else "nothing yet", ""
        if words[:1] == ["exec"] and "explain" in words:
            number = int(words[words.index("--file") + 1].split("/")[-1].split(".")[0])
            return 0, self.explain.get(number, ""), ""
        if words[:1] == ["logs"]:
            return 0, "Opening 'syscall' source with modern BPF probe\n" + self.falco_logs, ""
        if words[:1] == ["run"]:
            return self.run_code, "", ""
        return 0, "", ""


def no_sleep(_seconds):
    pass


def event(rule, container):
    return json.dumps({"rule": rule, "priority": "Warning", "output_fields": {"container.name": container}})


def test_a_burst_that_overflows_its_scenario_and_polling_a_whitelist_marks_both_pass():
    docker = Docker(explain={0: "├ Scenarios\n  └ 🟢 product/login-burst\nevt.Overflow", 1: "s02-enrich: Whitelisted (reason: status)"})
    out = replay.prove_crowdsec_explain(FILES, [BURST, POLLING], docker, sleep=no_sleep)
    assert out["ok"] is True and "2 bursts replayed through cscli explain" in out["detail"]
    start = next(c for c in docker.calls if c[1:3] == ["run", "-d"])
    assert "DISABLE_ONLINE_API=true" in start and "COLLECTIONS=crowdsecurity/nginx" in start
    mounted = [w.split(":", 1)[1] for w in start if w.endswith(":ro") and "/etc/crowdsec/" in w]
    assert sorted(mounted) == ["/etc/crowdsec/parsers/s02-enrich/aegis-status.yaml:ro", "/etc/crowdsec/scenarios/aegis-consumer-product.yaml:ro"]
    lines = docker.seen_replays["0.log"].splitlines()
    assert len(lines) == 25 and "try=0 " in lines[0] and "try=24 " in lines[24], "{n} numbers each line of a burst"
    assert docker.calls[-1][1:3] == ["rm", "-f"], "the container is always removed"


@pytest.mark.parametrize("explain, says", [
    ({0: "no bucket overflowed", 1: "Whitelisted"}, "a burst overflows: did not overflow product/login-burst"),
    ({0: "crowdsecurity/http-probing\nevt.Overflow", 1: "Whitelisted"}, "did not overflow product/login-burst (another scenario overflowed)"),
    ({0: "product/login-burst evt.Overflow", 1: "Scenarios crowdsecurity/http-crawl-non_statics evt.Overflow"}, "polling is quiet: raised an overflow where it must stay quiet"),
    ({0: "product/login-burst evt.Overflow", 1: "parsed, nothing else"}, "no whitelist marked it: it is quiet by luck"),
])
def test_a_burst_that_lands_wrong_fails_and_names_the_replay(explain, says):
    out = replay.prove_crowdsec_explain(FILES, [BURST, POLLING], Docker(explain=explain), sleep=no_sleep)
    assert out["ok"] is False and says in out["detail"]


def test_without_the_hub_or_the_image_a_burst_could_not_run_which_is_not_a_pass():
    out = replay.prove_crowdsec_explain(FILES, [BURST], Docker(hub=False), sleep=no_sleep, wait=0)
    assert out["ok"] is None and "the hub did not install crowdsecurity/nginx" in out["detail"]
    out = replay.prove_crowdsec_explain(FILES, [BURST], Docker(start_code=125), sleep=no_sleep)
    assert out["ok"] is None and "did not start" in out["detail"]


def test_an_action_that_raises_its_rule_and_one_that_stays_quiet_both_pass():
    docker = Docker(falco_logs=event("Ledger export tool outside its container", "billing") + "\n" + event("Something else", "unrelated"))
    out = replay.prove_falco_live(FILES, [ALARM, QUIET], docker, sleep=no_sleep)
    assert out["ok"] is True and "2 actions run under real Falco" in out["detail"]
    start = next(c for c in docker.calls if c[1:3] == ["run", "-d"])
    assert "--privileged" in start and "engine.kind=modern_ebpf" in start
    runs = [c for c in docker.calls if c[1:3] == ["run", "--rm"]]
    assert [c[c.index("--name") + 1] for c in runs] == ["billing", "calm"] and runs[0][-3:] == ["sh", "-c", "/tmp/ledger-export"]


@pytest.mark.parametrize("logs, says", [
    ("", 'the tool elsewhere alarms: the rule "Ledger export tool outside its container" did not fire'),
    (event("Read sensitive file untrusted", "billing"), "did not fire (Read sensitive file untrusted did)"),
    (event("Ledger export tool outside its container", "billing") + "\n" + event("Terminal shell in container", "calm"),
     "ordinary work is quiet: raised Terminal shell in container where it must stay quiet"),
])
def test_an_action_that_lands_wrong_fails_and_names_the_replay(logs, says):
    out = replay.prove_falco_live(FILES, [ALARM, QUIET], Docker(falco_logs=logs), sleep=no_sleep)
    assert out["ok"] is False and says in out["detail"]


def test_a_command_that_exits_badly_still_counts_but_a_container_docker_could_not_start_does_not():
    logs = event("Ledger export tool outside its container", "billing")
    assert replay.prove_falco_live(FILES, [ALARM], Docker(falco_logs=logs, run_code=127), sleep=no_sleep)["ok"] is True
    out = replay.prove_falco_live(FILES, [ALARM], Docker(falco_logs=logs, run_code=125), sleep=no_sleep)
    assert out["ok"] is None and "its container did not start" in out["detail"]


@pytest.mark.parametrize("item, says", [
    ({"replay": "crowdsec", "name": "x", "expect": {"quiet": True}}, "needs line"),
    ({"replay": "crowdsec", "name": "x", "line": "l", "repeat": 999999, "expect": {"quiet": True}}, "repeat is a whole number"),
    ({"replay": "crowdsec", "name": "x", "line": "l", "expect": {}}, "expect with overflow"),
    ({"replay": "falco", "name": "x", "container": {"name": "a b", "image": "i"}, "command": ["ls"], "expect": {"quiet": True}}, "a plain name"),
    ({"replay": "falco", "name": "x", "container": {"name": "a", "image": "i"}, "command": "ls /", "expect": {"quiet": True}}, "a list of words"),
    ({"replay": "wazuh", "name": "x", "expect": {"quiet": True}}, "replay is crowdsec or falco"),
    ({"replay": "falco", "expect": {"quiet": True}}, "needs a name and expect"),
])
def test_a_malformed_replay_is_named(item, says):
    assert says in replay.check(item, "samples/x.json, sample 1")


def test_the_example_folders_replays_are_read_and_run_only_where_docker_is(tmp_path):
    folder = consumer.Folder(ROOT / "examples" / "consumer-folder")
    assert not folder.problems and [len(folder.replays[d]) for d in ("crowdsec", "falco")] == [2, 2]
    lessons = consumer.starter_lessons() + folder.lessons
    from tune import render
    files = folder.add_rules(render.render_all(lessons))
    off = {c["name"]: c for c in prove.prove(files, lessons, docker=False, replays=folder.replays)}
    assert off["crowdsec.explain"]["ok"] is None and off["falco.live"]["ok"] is None
    # Inside the running system the tuning container has no Docker, and says where the replays do run.
    detectors = prove.Detectors(tmp_path / "c", tmp_path / "v", names=(), wait=0, sleep=no_sleep)
    live = {c["name"]: c for c in prove.prove(files, lessons, detectors=detectors, replays=folder.replays)}
    assert live["falco.live"]["ok"] is None and "prove DIR --docker" in live["falco.live"]["detail"]
    assert "crowdsec.explain" not in {c["name"] for c in prove.prove(files, lessons, docker=False)}, "no replays, no check"


def test_falcos_load_proof_checks_every_file_of_the_candidate():
    docker = Docker()
    assert prove.prove_falco_load(FILES, docker)["ok"] is True
    load = next(c for c in docker.calls if "--entrypoint" in c)
    assert load[-6:] == ["-V", "/etc/falco/falco_rules.yaml", "-V", "/v/aegis_overrides.yaml", "-V", "/v/consumer_product.yaml"]


@pytest.mark.skipif(prove.docker_available(prove.subprocess_runner) is not None, reason="needs Docker")
def test_the_real_images_run_the_example_folders_replays_and_none_fails():
    """The pinned CrowdSec and Falco images, for real. Where one cannot run (no hub, no eBPF) it says so,
    which this test accepts; what it never accepts is a replay that ran and landed wrong."""
    folder = consumer.Folder(ROOT / "examples" / "consumer-folder")
    from tune import render
    files = folder.add_rules(render.render_all(consumer.starter_lessons() + folder.lessons))
    checks = [replay.prove_crowdsec_explain(files, folder.replays["crowdsec"], prove.subprocess_runner),
              replay.prove_falco_live(files, folder.replays["falco"], prove.subprocess_runner)]
    assert not [c for c in checks if c["ok"] is False], checks
