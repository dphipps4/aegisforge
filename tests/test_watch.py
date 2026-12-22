"""The watches (intake/aegis_watch.py): Vault and drift, against settings, told through intake.

The Vault logic is tested with the per-minute counts of a real morning in which a Vault container hit its
memory limit twice under a burst of requests, came up sealed each time, and nobody was told.
"""
from __future__ import annotations

import io
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_intake_fakes import INTAKE_TOKEN, Receiver, runtime  # noqa: E402

import aegis_watch as vw  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

# Requests per minute (UTC) of a real morning: a burst, a lull, a flood.
MORNING = {
    '07:15': 5264, '07:16': 1962, '07:17': 400, '07:18': 518, '07:19': 538, '07:20': 548, '07:21': 560,
    '07:22': 568, '07:23': 578, '07:24': 4209, '07:25': 7247, '07:26': 7432, '07:27': 7598,
}


def at(hhmm: str, second: int = 30) -> datetime:
    hour, minute = hhmm.split(':')
    return datetime(2026, 12, 13, int(hour), int(minute), second, tzinfo=timezone.utc)


def minutes_up_to(hhmm: str) -> dict:
    return {f'2026-12-13T{k}': [v, 0] for k, v in MORNING.items() if k <= hhmm}


def audit_line(kind: str, stamp: str, error: str | None = None, path: str = 'transit/decrypt/example') -> bytes:
    entry = {'type': kind, 'time': stamp, 'auth': {'display_name': 'role-name-here'},
             'request': {'path': path, 'operation': 'update', 'remote_address': '192.0.2.10'}}
    if kind == 'response':
        entry['response'] = {'mount_type': 'transit'}
    if error:
        entry['error'] = error
    return (json.dumps(entry) + '\n').encode()


OK = {'sealed': False, 'restart_count': 2, 'started_at': 'T1', 'oom': False, 'memory_percent': 10.0, 'new_minutes': {}}


# ---- counting -------------------------------------------------------------------------------------------

def test_requests_and_refusals_are_counted_per_minute():
    minutes: dict = {}
    for line in (
        audit_line('request', '2026-12-13T07:15:01.1Z'),
        audit_line('response', '2026-12-13T07:15:01.2Z'),
        audit_line('request', '2026-12-13T07:15:59.9Z'),
        audit_line('response', '2026-12-13T07:15:59.9Z', error='1 error occurred:\n\t* permission denied\n\n'),
        audit_line('request', '2026-12-13T07:16:00.0Z'),
        b'not json at all\n',
        b'{"type": "request"}\n',
    ):
        vw.count_line(line, minutes)
    assert minutes == {'2026-12-13T07:15': [2, 1], '2026-12-13T07:16': [1, 0]}


def test_an_unrelated_error_is_not_a_refusal():
    minutes: dict = {}
    vw.count_line(audit_line('response', '2026-12-13T07:15:01Z', error='missing client token'), minutes)
    assert minutes == {'2026-12-13T07:15': [0, 0]}


def test_the_file_is_read_from_a_saved_offset_and_only_whole_lines():
    first = audit_line('request', '2026-12-13T07:15:01Z') + audit_line('request', '2026-12-13T07:15:02Z')
    half = audit_line('request', '2026-12-13T07:15:03Z')[:-1]  # a line Vault is still writing
    data = first + half
    minutes: dict = {}
    offset = vw.read_new_lines(io.BytesIO(data), 0, len(data), minutes)
    assert offset == len(first) and minutes == {'2026-12-13T07:15': [2, 0]}
    more = data + b'\n' + audit_line('request', '2026-12-13T07:16:00Z')
    minutes = {}
    offset2 = vw.read_new_lines(io.BytesIO(more), offset, len(more), minutes)
    assert minutes == {'2026-12-13T07:15': [1, 0], '2026-12-13T07:16': [1, 0]}
    assert offset2 == len(more)


def test_the_first_run_starts_at_the_end_and_counts_no_history():
    data = audit_line('request', '2026-12-13T07:15:01Z') * 50
    minutes: dict = {}
    assert vw.read_new_lines(io.BytesIO(data), None, len(data), minutes) == len(data)
    assert minutes == {}


def test_a_shorter_file_means_rotation_and_the_offset_resets_to_zero():
    data = audit_line('request', '2026-12-13T07:15:01Z') * 3
    minutes: dict = {}
    offset = vw.read_new_lines(io.BytesIO(data), len(data) + 10_000, len(data), minutes)
    assert minutes == {'2026-12-13T07:15': [3, 0]}
    assert offset == len(data)


# ---- the rate rule, on the real counts ------------------------------------------------------------------

def test_the_rate_rule_fires_at_0716_and_not_before():
    for hhmm in ('07:14', '07:15'):
        fires, _ = vw.rate_fires(minutes_up_to(hhmm), at(hhmm))
        assert not fires, hhmm
    fires, peak = vw.rate_fires(minutes_up_to('07:16'), at('07:16'))
    assert fires and peak == 5264


def test_the_rate_rule_stays_quiet_in_the_lull_and_fires_again_in_the_flood():
    assert not vw.rate_fires(minutes_up_to('07:19'), at('07:19'))[0]
    assert not vw.rate_fires(minutes_up_to('07:24'), at('07:24'))[0]  # one hot minute is not two
    assert vw.rate_fires(minutes_up_to('07:25'), at('07:25'))[0]


def test_one_burst_minute_alone_never_fires():
    assert not vw.rate_fires({'2026-12-13T07:15': [99999, 0]}, at('07:15'))[0]


def test_evaluate_raises_the_rate_alert_at_0716_without_a_call():
    state: dict = {}
    first, state = vw.evaluate(state, {**OK, 'new_minutes': {'2026-12-13T07:15': [5264, 0]}}, at('07:15'))
    assert first == []
    second, state = vw.evaluate(state, {**OK, 'new_minutes': {'2026-12-13T07:16': [1962, 0]}}, at('07:16'))
    assert [(a.key, a.call) for a in second] == [(vw.KEY_RATE, False)]


# ---- memory and refusals --------------------------------------------------------------------------------

def test_memory_needs_five_consecutive_rounds_above_75_percent():
    state: dict = {}
    fired = []
    for i, pct in enumerate([80, 80, 80, 80, 80]):
        alerts, state = vw.evaluate(state, {**OK, 'memory_percent': pct}, at(f'08:{i:02d}'))
        fired.append([a.key for a in alerts])
    assert fired == [[], [], [], [], [vw.KEY_MEMORY]]


def test_one_dip_resets_the_memory_streak():
    state: dict = {}
    for i, pct in enumerate([80, 80, 80, 80, 74.9, 80, 80, 80, 80]):
        alerts, state = vw.evaluate(state, {**OK, 'memory_percent': pct}, at(f'08:{i:02d}'))
        assert alerts == []
    assert vw.memory_streak(4, 75.0) == 0  # exactly 75 is not above
    assert vw.memory_streak(4, None) == 4  # an unreadable run changes nothing


def test_memory_alert_does_not_call():
    state = {'memory_streak': 4}
    alerts, _ = vw.evaluate(state, {**OK, 'memory_percent': 90.0}, at('08:00'))
    assert [(a.key, a.call) for a in alerts] == [(vw.KEY_MEMORY, False)]


def test_refusals_need_50_a_minute_for_three_minutes_in_a_row():
    def counts(*per_minute):
        return {f'2026-12-13T09:{i:02d}': [0, d] for i, d in enumerate(per_minute)}
    assert vw.refusals_fire(counts(50, 50, 50), at('09:02'))[0]
    assert not vw.refusals_fire(counts(50, 49, 50), at('09:02'))[0]
    assert not vw.refusals_fire(counts(50, 50), at('09:01'))[0]
    assert not vw.refusals_fire(counts(500, 500, 0), at('09:02'))[0]


def test_refusal_alert_does_not_call():
    minutes = {f'2026-12-13T09:{i:02d}': [0, 60] for i in range(3)}
    alerts, _ = vw.evaluate({}, {**OK, 'new_minutes': minutes}, at('09:02'))
    assert [(a.key, a.call) for a in alerts] == [(vw.KEY_REFUSALS, False)]


# ---- sealed, restarted, OOM ----------------------------------------------------------------------------

def test_a_sealed_vault_calls_at_once():
    alerts, _ = vw.evaluate({}, {**OK, 'sealed': True}, at('07:38'))
    assert [(a.key, a.call) for a in alerts] == [(vw.KEY_SEALED, True)]
    assert 'SEALED' in alerts[0].summary


def test_a_restart_calls_and_the_first_run_only_sets_the_baseline():
    alerts, state = vw.evaluate({}, {**OK, 'restart_count': 5}, at('07:38'))
    assert alerts == []
    alerts, state = vw.evaluate(state, {**OK, 'restart_count': 6}, at('07:39'))
    assert [(a.key, a.call) for a in alerts] == [(vw.KEY_SEALED, True)]
    assert 'restarted' in alerts[0].summary


def test_an_oom_kill_with_a_new_start_calls():
    state = {'restart_count': 2, 'started_at': 'T1'}
    alerts, _ = vw.evaluate(state, {**OK, 'oom': True, 'started_at': 'T2'}, at('07:38'))
    assert alerts and alerts[0].call and 'killed for memory' in alerts[0].summary
    # the flag stays set until the next start: the same start is not reported twice
    alerts, _ = vw.evaluate({'restart_count': 2, 'started_at': 'T2'}, {**OK, 'oom': True, 'started_at': 'T2'}, at('07:39'))
    assert alerts == []


def test_a_healthy_quiet_vault_raises_nothing():
    alerts, _ = vw.evaluate({'restart_count': 2, 'started_at': 'T1'}, OK, at('07:00'))
    assert alerts == []


def test_unknown_readings_raise_nothing():
    unknown = {'sealed': None, 'restart_count': None, 'started_at': None, 'oom': None, 'memory_percent': None,
               'new_minutes': {}}
    alerts, _ = vw.evaluate({'restart_count': 2, 'started_at': 'T1'}, unknown, at('07:00'))
    assert alerts == []


# ---- de-duplication, unseal -----------------------------------------------------------------------------

def test_each_alert_is_raised_at_most_once_in_15_minutes():
    state: dict = {}
    sealed = {**OK, 'sealed': True}
    sent = []
    for minute in range(0, 31):
        alerts, state = vw.evaluate(state, sealed, at(f'10:{minute:02d}', 0))
        if alerts:
            sent.append(minute)
    assert sent == [0, 15, 30]


def test_alerts_are_deduplicated_per_key():
    state: dict = {}
    alerts, state = vw.evaluate(state, {**OK, 'sealed': True}, at('10:00'))
    assert len(alerts) == 1
    flood = {f'2026-12-13T10:0{i}': [5000, 0] for i in range(3)}
    alerts, state = vw.evaluate(state, {**OK, 'sealed': True, 'new_minutes': flood}, at('10:02'))
    assert [a.key for a in alerts] == [vw.KEY_RATE]


def test_unseal_is_started_when_sealed_and_spaced_five_minutes_apart():
    assert vw.should_unseal({}, True, 1000.0)
    assert not vw.should_unseal({'last_unseal': 1000.0}, True, 1000.0 + 299)
    assert vw.should_unseal({'last_unseal': 1000.0}, True, 1000.0 + 300)
    assert not vw.should_unseal({}, False, 1000.0)
    assert not vw.should_unseal({}, None, 1000.0)


# ---- the round: settings in, intake told ------------------------------------------------------------------
class Docker:
    """Docker's socket, as a function: container state, memory, and the restarts it was asked for."""

    def __init__(self, restart_count=2, started="T1", oom=False, used=100, limit=1000, status=200):
        self.state = {"RestartCount": restart_count, "State": {"OOMKilled": oom, "StartedAt": started}}
        self.stats = {"memory_stats": {"usage": used + 50, "limit": limit, "stats": {"inactive_file": 50}}}
        self.status, self.asked = status, []

    def __call__(self, settings, method, path, timeout=20):
        self.asked.append((method, path.split("?")[0]))
        if self.status != 200:
            return self.status, None
        if method == "POST":
            return 204, None
        return 200, self.stats if path.split("?")[0].endswith("/stats") else self.state


@pytest.fixture
def vault():
    made = Receiver(lambda req: (200, {"sealed": False}))
    yield made
    made.close()


@pytest.fixture
def heard():
    made = Receiver(lambda req: (200, {"told": []}))
    yield made
    made.close()


class Vault:
    """Vault's seal-status endpoint, sealed or not."""

    def __init__(self, sealed):
        outer = self
        self.sealed = sealed

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                data = json.dumps({"sealed": outer.sealed}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def settings(tmp_path, heard, **more):
    secrets = tmp_path / "secrets"
    secrets.mkdir(exist_ok=True)
    (secrets / "intake-token").write_text("watch-token\n")
    audit = tmp_path / "audit.log"
    audit.touch()
    return vw.Settings(host="security", intake_url=heard.url, secrets_dir=secrets, state_dir=tmp_path, vault_audit_log=audit, **more)


def test_a_sealed_vault_is_told_through_intake_with_a_call_and_its_unsealer_is_restarted(tmp_path, heard):
    sealed = Vault(True)
    try:
        docker = Docker()
        s = settings(tmp_path, heard, vault_url=sealed.url, unseal_container="aegis-vault-unseal")
        alerts = vw.run_once(s, at("07:38"), api=docker)
        assert [(a.key, a.call) for a in alerts] == [(vw.KEY_SEALED, True)]
        request = heard.requests[0]
        assert request["path"] == "/v1/watch" and {k.lower(): v for k, v in request["headers"].items()}["authorization"] == "Bearer watch-token"
        assert json.loads(request["body"]) == {"server": "security", "rule": vw.KEY_SEALED, "summary": "Vault is SEALED", "call": True}
        assert ("POST", "/containers/aegis-vault-unseal/restart") in docker.asked
        # A minute later it is still sealed: not told again inside 15 minutes, not unsealed again inside 5.
        docker.asked.clear()
        assert vw.run_once(s, at("07:39"), api=docker) == [] and len(heard.requests) == 1
        assert not [a for a in docker.asked if a[0] == "POST"]
    finally:
        sealed.close()


def test_with_no_unsealer_named_a_sealed_vault_is_only_told(tmp_path, heard):
    sealed = Vault(True)
    try:
        docker = Docker()
        vw.run_once(settings(tmp_path, heard, vault_url=sealed.url), at("07:38"), api=docker)
        assert len(heard.requests) == 1 and not [a for a in docker.asked if a[0] == "POST"]
    finally:
        sealed.close()


def test_no_audit_log_text_reaches_intake_or_the_state_file(tmp_path, heard):
    open_vault = Vault(False)
    try:
        s = settings(tmp_path, heard, vault_url=open_vault.url)
        vw.run_once(s, at("07:14"), api=Docker())           # the first round only finds the end of the log
        with open(s.vault_audit_log, "ab") as log:
            for minute in ("07:15", "07:16"):
                for i in range(1200):
                    log.write(audit_line("request", f"2026-12-13T{minute}:{i % 60:02d}Z", path="secret/data/customers/SECRET-PATH-MARKER"))
        alerts = vw.run_once(s, at("07:16"), api=Docker())
        assert [a.key for a in alerts] == [vw.KEY_RATE]
        sent, kept = json.dumps(heard.requests), s.state_file.read_text()
        for private in ("SECRET-PATH-MARKER", "role-name-here", "192.0.2.10", "transit"):
            assert private not in sent and private not in kept
        state = json.loads(kept)
        assert state["minutes"] == {"2026-12-13T07:15": [1200, 0], "2026-12-13T07:16": [1200, 0]}
        assert oct(s.state_file.stat().st_mode & 0o777) == "0o600"
    finally:
        open_vault.close()


def test_seal_state_reads_the_endpoint_and_says_unknown_when_it_cannot(tmp_path, heard):
    sealed = Vault(True)
    try:
        assert vw.seal_state(settings(tmp_path, heard, vault_url=sealed.url)) is True
        sealed.sealed = False
        assert vw.seal_state(settings(tmp_path, heard, vault_url=sealed.url)) is False
    finally:
        sealed.close()
    assert vw.seal_state(settings(tmp_path, heard, vault_url="http://127.0.0.1:9")) is None


def test_container_facts_come_from_dockers_socket_and_survive_its_failure(tmp_path, heard):
    s = settings(tmp_path, heard, vault_url="http://unused", vault_container="my-vault")
    docker = Docker(restart_count=7, started="T9", oom=True, used=800, limit=1000)
    assert vw.container_facts(s, docker) == {"restart_count": 7, "started_at": "T9", "oom": True, "memory_percent": 80.0}
    assert docker.asked == [("GET", "/containers/my-vault/json"), ("GET", "/containers/my-vault/stats")]
    unknown = {"restart_count": None, "started_at": None, "oom": None, "memory_percent": None}
    assert vw.container_facts(s, Docker(status=404)) == unknown

    def broken(*args, **kwargs):
        raise OSError("no socket")
    assert vw.container_facts(s, broken) == unknown


def test_with_no_docker_socket_the_container_readings_are_unknown_and_a_sealed_vault_is_still_told(tmp_path, heard):
    sealed = Vault(True)
    try:
        s = settings(tmp_path, heard, vault_url=sealed.url, unseal_container="aegis-vault-unseal", docker_socket=str(tmp_path / "no-socket"))
        assert vw.container_facts(s) == {"restart_count": None, "started_at": None, "oom": None, "memory_percent": None}
        alerts = vw.run_once(s, at("07:38"))            # the real Docker function, and no socket to call
        assert [(a.key, a.call) for a in alerts] == [(vw.KEY_SEALED, True)] and len(heard.requests) == 1
    finally:
        sealed.close()


def test_new_audit_counts_keeps_its_offset_when_the_log_is_gone(tmp_path, heard):
    s = settings(tmp_path, heard, vault_url="http://unused")
    s.vault_audit_log.unlink()
    assert vw.new_audit_counts(s, {"offset": 123}) == ({}, 123)


def test_intake_down_never_stops_a_round(tmp_path, heard):
    sealed = Vault(True)
    try:
        s = settings(tmp_path, heard, vault_url=sealed.url)
        s.intake_url = "http://127.0.0.1:9"
        assert [a.key for a in vw.run_once(s, at("07:38"), api=Docker())] == [vw.KEY_SEALED]
    finally:
        sealed.close()


def test_every_setting_comes_from_the_environment_and_nothing_is_watched_by_default():
    quiet = vw.Settings.from_env({})
    assert quiet.vault_url == "" and quiet.drift_roots == [] and quiet.vault_container == "aegis-vault"
    s = vw.Settings.from_env({"AEGIS_HOST_NAME": "data", "AEGIS_WATCH_VAULT_URL": "https://vault:8200/", "AEGIS_WATCH_DRIFT_ROOTS": "/a:/b",
                              "AEGIS_WATCH_INTERVAL": "nonsense", "AEGIS_WATCH_STATE_DIR": "/state"})
    assert (s.host, s.vault_url, s.drift_roots, s.interval) == ("data", "https://vault:8200", ["/a", "/b"], 60)
    assert s.state_file == Path("/state/watch-state.json") and s.manifest == Path("/state/drift-manifest.json")


# ---- intake's door for a watch ---------------------------------------------------------------------------
def post(url, payload, token=INTAKE_TOKEN):
    import urllib.error
    import urllib.request
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, json.loads(answer.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def test_intake_tells_every_channel_of_a_watch_and_the_phone_rings_only_when_told(tmp_path):
    from aegis_intake import make_handler
    receivers = {"ntfy": Receiver(), "slack": Receiver(), "betterstack": Receiver()}
    intake = runtime(tmp_path, **receivers)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(intake))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/v1/watch"
    try:
        status, body = post(url, {"server": "security", "rule": vw.KEY_SEALED, "summary": "Vault is SEALED", "call": True})
        assert status == 200 and body["told"] == ["betterstack", "ntfy", "slack"]
        incident = json.loads(receivers["betterstack"].requests[-1]["body"])
        assert incident["call"] is True and "Vault is SEALED" in incident["name"]
        status, _ = post(url, {"server": "data", "rule": vw.KEY_DRIFT, "summary": "1 file differs from what the last deploy left: changed /x"})
        assert status == 200 and json.loads(receivers["betterstack"].requests[-1]["body"])["call"] is False
        assert "1 file differs" in json.dumps(receivers["ntfy"].requests[-1])
        assert post(url, {"server": "data"})[0] == 400
        assert post(url, {"rule": "x", "summary": "y"}, token="wrong")[0] == 401
    finally:
        server.shutdown()
        server.server_close()
        for r in receivers.values():
            r.close()


# ---- drift ------------------------------------------------------------------------------------------------
@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "opt"
    (root / "systemd").mkdir(parents=True)
    (root / "docker-compose.yml").write_text("services: {}\n")
    (root / "systemd" / "a.service").write_text("[Unit]\n")
    (root / "current").symlink_to("docker-compose.yml")
    return root, tmp_path / "state" / "manifest.json", tmp_path / "deploying"


def test_a_freshly_recorded_tree_has_no_drift(tree):
    root, manifest, marker = tree
    assert vw.record([str(root)], manifest, marker) == 3
    assert vw.check([str(root)], manifest, marker) == ("ok", [])
    assert oct(manifest.stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("change, expected, name", [
    (lambda r: (r / "docker-compose.yml").write_text("services: {evil: {}}\n"), "changed", "docker-compose.yml"),
    (lambda r: (r / "systemd" / "backdoor.service").write_text("[Service]\n"), "new", "systemd/backdoor.service"),
    (lambda r: (r / "systemd" / "a.service").unlink(), "missing", "systemd/a.service"),
])
def test_every_kind_of_drift_is_reported(tree, change, expected, name):
    root, manifest, marker = tree
    vw.record([str(root)], manifest, marker)
    change(root)
    assert vw.check([str(root)], manifest, marker) == ("drift", [(expected, f"{root}/{name}")])


def test_a_repointed_symlink_is_drift(tree):
    root, manifest, marker = tree
    vw.record([str(root)], manifest, marker)
    (root / "current").unlink()
    (root / "current").symlink_to("/etc/shadow")
    assert vw.check([str(root)], manifest, marker) == ("drift", [("changed", f"{root}/current")])


def test_a_deploy_in_progress_is_not_checked_and_one_that_died_is_reported_after_the_grace(tree):
    root, manifest, marker = tree
    vw.record([str(root)], manifest, marker)
    (root / "docker-compose.yml").write_text("changing on purpose\n")
    marker.write_text("now")
    assert vw.check([str(root)], manifest, marker) == ("deploying", [])
    old = time.time() - vw.DEPLOY_GRACE - 60
    os.utime(marker, (old, old))
    assert vw.check([str(root)], manifest, marker)[0] == "drift"


def test_recording_clears_the_deploy_marker_and_no_record_is_said_not_crashed(tree):
    root, manifest, marker = tree
    assert vw.check([str(root)], manifest, marker) == ("no-record", [])
    marker.write_text("now")
    vw.record([str(root)], manifest, marker)
    assert not marker.exists()


def test_the_command_line_marks_records_and_checks_and_takes_its_folders_from_settings(tree, tmp_path, monkeypatch, capsys):
    root, _, _ = tree
    monkeypatch.setenv("AEGIS_WATCH_DRIFT_ROOTS", str(root))
    monkeypatch.setenv("AEGIS_WATCH_STATE_DIR", str(tmp_path / "state"))
    assert vw.main(["drift", "deploying"]) == 0 and (tmp_path / "state" / "deploying").exists()
    assert vw.main(["drift", "record"]) == 0 and not (tmp_path / "state" / "deploying").exists()
    assert json.loads((tmp_path / "state" / "drift-manifest.json").read_text())["roots"] == [str(root)]
    assert vw.main(["drift", "check"]) == 0
    (root / "systemd" / "backdoor.service").write_text("[Service]\n")
    capsys.readouterr()
    assert vw.main(["drift", "check"]) == 1
    assert capsys.readouterr().out.splitlines() == [f"DRIFT new {root}/systemd/backdoor.service"]
    monkeypatch.setenv("AEGIS_WATCH_DRIFT_ROOTS", "")
    assert vw.main(["drift", "check"]) == 2, "no folder named is a mistake, not a pass"


def test_drift_is_told_once_again_when_it_changes_and_again_after_six_hours(tree, tmp_path, heard):
    root, _, _ = tree
    s = settings(tmp_path, heard, drift_roots=[str(root)], drift_every=300)
    vw.record(s.drift_roots, s.manifest, s.marker)
    assert vw.run_once(s, at("10:00")) == [] and not heard.requests
    (root / "systemd" / "backdoor.service").write_text("[Service]\n")
    assert vw.run_once(s, at("10:01")) == [], "checked every five minutes, not every round"
    told = vw.run_once(s, at("10:05"))
    assert [(a.key, a.call) for a in told] == [(vw.KEY_DRIFT, False)]
    assert told[0].summary == f"1 file differs from what the last deploy left: new {root}/systemd/backdoor.service"
    assert vw.run_once(s, at("10:10")) == [], "the same difference is not told again"
    (root / "docker-compose.yml").write_text("services: {evil: {}}\n")
    assert "2 files differ" in vw.run_once(s, at("10:15"))[0].summary
    assert vw.run_once(s, at("16:10")) == [] and len(vw.run_once(s, at("16:20"))) == 1, "still standing six hours on"
    vw.record(s.drift_roots, s.manifest, s.marker)
    assert vw.run_once(s, at("16:30")) == [] and "drift_seen" not in json.loads(s.state_file.read_text())


def test_more_than_five_differences_are_counted_not_listed(tree):
    found = [("new", f"/opt/f{i}") for i in range(8)]
    alert, _ = vw.drift_alert({}, found, 1000.0)
    assert alert.summary.startswith("8 files differ") and alert.summary.endswith("new /opt/f4, and 3 more")


# ---- the wiring -------------------------------------------------------------------------------------------
def test_the_watch_runs_from_intakes_image_read_only_and_holds_no_docker_socket():
    import yaml
    compose = yaml.safe_load((ROOT / "deploy" / "compose" / "aegisforge.yml").read_text())
    watch = compose["services"]["watch"]
    assert watch["profiles"] == ["watch"] and watch["read_only"] is True and watch["cap_drop"] == ["ALL"]
    assert watch["entrypoint"] == ["python3", "/opt/aegisforge/intake/aegis_watch.py"]
    mounts = [str(v) for v in watch["volumes"]]
    assert not any("docker.sock" in m for m in mounts), "a socket mounted read-only still takes every command"
    assert all(m.endswith(":ro") for m in mounts if "aegis-watch" not in m), mounts
    assert "aegis_watch.py" in (ROOT / "intake" / "Dockerfile").read_text()
    # Found on the first real start: root with every capability dropped cannot write a folder another
    # user owns, and the image's health check asks a port this container never opens.
    assert "aegis-watch:/state" in mounts and watch["environment"]["AEGIS_WATCH_STATE_DIR"] == "/state"
    assert watch["healthcheck"] == {"disable": True}
