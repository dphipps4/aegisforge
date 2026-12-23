"""The ladder's first two rungs, run for real with stand-in system commands.

Every system command the script calls (iptables, systemd-run, docker, curl ...) is replaced by a
small recorder on PATH, so the tests see exactly what would have been run, in order."""
import os
import stat
import subprocess
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "ladder" / "aegis-ladder"
COMMANDS = ["iptables", "systemd-run", "systemctl", "docker", "curl", "rsync", "logger", "ss",
            "journalctl", "last", "timeout"]
RECORDER = """#!/bin/bash
name=$(basename "$0")
if [[ "$name" == timeout ]]; then shift; exec "$@"; fi
input=""
if [[ "$name" == docker || "$name" == curl ]]; then input=$(cat); fi
printf '%s %s\\n' "$name" "$*" >> "$AEGIS_CALLS"
[[ -n "$input" ]] && printf '%s\\n' "$input" >> "$AEGIS_CALLS.input"
if [[ "$name" == docker && "$input" == *pg_has_role* ]]; then cat "$AEGIS_FAKE_RO" 2>/dev/null; fi
fail=" $AEGIS_FAIL "
[[ "$fail" == *" $name "* ]] && exit 1
exit 0
"""


@pytest.fixture
def box(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in COMMANDS:
        path = bin_dir / name
        path.write_text(RECORDER)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "intake-token").write_text("tok-for-tests\n")
    conf = tmp_path / "ladder.conf"
    conf.write_text("KEEP_OPEN=10.0.1.10:5432\nINTAKE_URL=https://security.test:8090\nRELEASE_MINUTES=30\n")
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", AEGIS_RUN_DIR=str(run_dir),
               AEGIS_LADDER_CONF=str(conf), AEGIS_EVIDENCE_ROOT=str(tmp_path / "incidents"),
               AEGIS_CALLS=str(tmp_path / "calls"), AEGIS_FAIL="", AEGIS_FAKE_RO=str(tmp_path / "ro"))

    class Box:
        def __init__(self):
            self.env, self.conf, self.run_dir, self.tmp = env, conf, run_dir, tmp_path

        def run(self, *args, fail=""):
            return subprocess.run(["bash", str(SCRIPT), *args], env=dict(self.env, AEGIS_FAIL=fail),
                                  capture_output=True, text=True)

        def calls(self):
            path = self.tmp / "calls"
            return path.read_text().splitlines() if path.exists() else []

        def said(self):
            path = Path(str(self.tmp / "calls") + ".input")
            return path.read_text() if path.exists() else ""

    return Box()


def test_a_trip_saves_evidence_before_it_touches_the_firewall(box):
    assert box.run("trip", "keys folder changed").returncode == 0
    calls = box.calls()
    first_firewall_change = next(i for i, c in enumerate(calls) if c.startswith("iptables -N"))
    assert any(c.startswith("ss ") for c in calls[:first_firewall_change])
    assert list((box.tmp / "incidents").glob("incident-*/state.txt"))


def test_block_keeps_the_products_database_path_and_drops_the_rest_of_the_private_network(box):
    box.run("trip")
    rules = [c for c in box.calls() if c.startswith("iptables -A AEGIS_BLOCK")]
    keep = next(i for i, c in enumerate(rules) if "-s 10.0.1.10 -p tcp --dport 5432 -j RETURN" in c)
    drop = next(i for i, c in enumerate(rules) if "-s 10.0.0.0/16 -j DROP" in c)
    assert keep < drop
    assert any("-i tailscale0 -j RETURN" in c for c in rules)
    assert any("ESTABLISHED,RELATED -j RETURN" in c for c in rules)
    assert sum("-j DROP" in c for c in rules) == 1          # only the private network is cut
    assert any(c == "iptables -I FORWARD 1 -j AEGIS_BLOCK" for c in box.calls()) or \
        any(c == "iptables -C FORWARD -j AEGIS_BLOCK" for c in box.calls())
    # Docker rewrites the top of FORWARD when it starts; the chain it never rewrites is blocked too.
    assert any(c in ("iptables -I DOCKER-USER 1 -j AEGIS_BLOCK", "iptables -C DOCKER-USER -j AEGIS_BLOCK") for c in box.calls())


def test_read_only_moves_the_login_from_the_writing_group_to_the_reading_group(box):
    box.run("trip")
    said = box.said()
    assert "REVOKE app_rw FROM svc_app; GRANT app_ro TO svc_app;" in said
    assert "pg_terminate_backend" in said


def test_rung_two_waits_for_a_person_when_it_is_set_to_ask(box):
    box.conf.write_text(box.conf.read_text() + "RUNG2_MODE=ask\n")
    box.run("trip")
    assert "REVOKE app_rw" not in box.said()
    assert any(c.startswith("iptables -A AEGIS_BLOCK") for c in box.calls())


def test_a_trip_fires_once(box):
    box.run("trip")
    before = len(box.calls())
    box.run("trip")
    assert len(box.calls()) == before


@pytest.mark.parametrize("value", ["45", "0", "soon", ""])
def test_the_release_limit_is_a_ceiling(box, value):
    box.conf.write_text(f"RELEASE_MINUTES={value}\n")
    box.run("trip")
    assert any("--on-active=30min" in c for c in box.calls() if c.startswith("systemd-run"))


def test_a_failed_step_never_stops_the_rest(box):
    result = box.run("trip", fail="iptables docker rsync")
    assert result.returncode == 0
    assert any(c.startswith("curl") for c in box.calls())            # still told
    assert any(c.startswith("systemd-run") for c in box.calls())     # still bounded


def test_a_release_timer_that_cannot_be_armed_is_told_at_once(box):
    box.run("trip", fail="systemd-run")
    assert any('"event":"release_timer_failed"' in c for c in box.calls() if c.startswith("curl"))


def test_the_token_never_appears_in_a_process_argument(box):
    box.run("trip")
    assert not any("tok-for-tests" in c for c in box.calls())
    assert "Bearer tok-for-tests" in box.said()                       # it went on standard input


def test_a_maintenance_window_alerts_but_does_not_contain(box):
    assert box.run("window", "20").returncode == 0
    box.run("trip")
    assert not any(c.startswith("iptables") for c in box.calls())
    assert not (box.run_dir / "ladder.active").exists()


def test_an_expired_window_does_not_hold_back_a_trip(box):
    (box.run_dir / "ladder.window").write_text(f"{int(time.time()) - 5}\n")
    box.run("trip")
    assert any(c.startswith("iptables -A AEGIS_BLOCK") for c in box.calls())


def test_a_garbled_window_file_does_not_hold_back_a_trip(box):
    (box.run_dir / "ladder.window").write_text("tomorrow\n")
    box.run("trip")
    assert (box.run_dir / "ladder.active").exists()


def test_a_window_is_refused_over_120_minutes_and_while_contained(box):
    assert box.run("window", "121").returncode == 2
    assert box.run("window", "0").returncode == 2
    box.run("trip")
    assert box.run("window", "10").returncode == 3


def test_the_timer_does_not_release_over_a_persons_hold(box):
    box.run("trip")
    box.run("hold")
    box.run("release", "--auto")
    assert (box.run_dir / "ladder.active").exists()
    assert not any(c.startswith("iptables -X") for c in box.calls())


def test_the_timer_release_lifts_both_rungs_and_says_it_is_not_an_all_clear(box):
    box.run("trip")
    box.run("release", "--auto")
    assert not (box.run_dir / "ladder.active").exists()
    assert any(c == "iptables -X AEGIS_BLOCK" for c in box.calls())
    said = box.said()
    assert "REVOKE app_ro FROM svc_app; GRANT app_rw TO svc_app;" in said
    assert any("NOT an all-clear" in c for c in box.calls() if c.startswith("curl"))


def test_a_person_can_release_a_hold(box):
    box.run("trip")
    box.run("hold")
    box.run("release")
    assert not (box.run_dir / "ladder.active").exists()
    assert not (box.run_dir / "ladder.hold").exists()


def test_a_role_name_that_is_not_a_plain_name_is_refused(box):
    box.conf.write_text("PRODUCT_LOGIN=svc_app; DROP TABLE x\n")
    result = box.run("trip")
    assert result.returncode == 2
    assert box.calls() == []


def test_what_the_ladder_tells_intake_is_what_intake_reads(box):
    """The ladder and intake are two programs; this feeds one's exact words to the other."""
    import json
    import sys
    sys.path.insert(0, str(SCRIPT.parents[1] / "intake"))
    from aegis_normalize import ladder_message
    box.run("trip", 'keys folder "changed" at C:\\x\tand more')      # quotes, a backslash, a tab
    box.run("release", "--now")
    bodies = [c.split(" -d ", 1)[1].rsplit(" https://", 1)[0] for c in box.calls() if c.startswith("curl")]
    events = [ladder_message(json.loads(body)).event for body in bodies]
    assert events == ["trip", "release"]
    assert "keys folder 'changed' at C:xand more" in json.loads(bodies[0])["summary"]


def test_a_trip_ends_vaults_database_logins_with_its_own_credential_on_standard_input(box):
    approle = box.tmp / "approle"
    approle.write_text("role-id-for-tests\nsecret-id-for-tests\n")
    box.conf.write_text(box.conf.read_text() + f"VAULT_APPROLE_FILE={approle}\nVAULT_LEASE_PREFIX=database/creds\n")
    assert box.run("trip").returncode == 0
    call = next(c for c in box.calls() if c.startswith("docker exec -i aegis-vault"))
    assert "vault lease revoke -prefix" in call and call.endswith("sh database/creds")
    assert "secret-id-for-tests" not in " ".join(box.calls()), "the credential must never be a process argument"
    assert "secret-id-for-tests" in box.said()                       # it went in on standard input
    told = next(c for c in box.calls() if c.startswith("curl") and '"event":"trip"' in c)
    assert "Vault's database logins are revoked" in told


def test_with_no_credential_the_vault_step_is_skipped_and_nothing_is_said_of_it(box):
    box.conf.write_text(box.conf.read_text() + f"VAULT_APPROLE_FILE={box.tmp / 'absent'}\n")
    box.run("trip")
    assert not any("aegis-vault" in c for c in box.calls())
    assert "Vault" not in next(c for c in box.calls() if c.startswith("curl"))


def test_a_vault_that_refuses_is_said_and_the_trip_still_finishes(box):
    approle = box.tmp / "approle"
    approle.write_text("r\ns\n")
    box.conf.write_text(box.conf.read_text() + f"VAULT_APPROLE_FILE={approle}\n")
    assert box.run("trip", fail="docker").returncode == 0
    told = next(c for c in box.calls() if c.startswith("curl") and '"event":"trip"' in c)
    assert "could NOT be revoked" in told and any(c.startswith("systemd-run") for c in box.calls())


def test_a_lease_prefix_that_is_not_plain_is_refused(box):
    box.conf.write_text(box.conf.read_text() + 'VAULT_LEASE_PREFIX=database/creds; rm -rf /\n')
    result = box.run("status")
    assert result.returncode == 2 and "not a plain lease prefix" in result.stderr
