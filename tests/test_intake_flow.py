"""Intake end to end against stand-in receivers and a fake database."""
import json
import logging
import ssl
import threading
import urllib.error
import urllib.request

import pytest
from test_intake_fakes import (ALL_SECRETS, BS_TOKEN, INTAKE_TOKEN, NTFY_TOKEN, SLACK_SECRET, SMTP_PASSWORD, Clock,
                               FakeDB, FakeSMTP, Receiver, default_channels, runtime, wazuh)

from aegis_intake import make_handler  # noqa: E402


@pytest.fixture
def receivers():
    made = {"ntfy": Receiver(), "slack": Receiver(), "betterstack": Receiver()}
    yield made
    for r in made.values():
        r.close()


def wired(tmp_path, receivers, **kw):
    return runtime(tmp_path, ntfy=receivers["ntfy"], slack=receivers["slack"], betterstack=receivers["betterstack"], **kw)


def test_one_channel_failing_does_not_stop_the_others(tmp_path, receivers):
    receivers["slack"].respond = lambda req: (500, {"error": "down"})
    intake = wired(tmp_path, receivers)
    out = intake.handle("wazuh", wazuh(level=12))
    channels = out["channels"]
    assert channels["slack"]["status"] == "failed"
    assert channels["ntfy"]["status"] == "sent" and channels["betterstack"]["status"] == "sent"
    assert "email" not in channels  # ladder_only: an ordinary alert never goes to email
    assert receivers["ntfy"].requests[0]["headers"]["Priority"] == "urgent"  # level 12 is urgent
    assert intake.db.alerts[out["alerts"][0]["id"]]["told_channels"] == ["betterstack", "ntfy"]
    assert out["alerts"][0]["state"] == "told"


def test_a_level_below_a_channels_minimum_is_recorded_and_not_sent(tmp_path, receivers):
    intake = wired(tmp_path, receivers)
    out = intake.handle("falco", {"rule": "Read sensitive file", "priority": "Notice", "hostname": "web-1",
                                  "output": "a file was read"})
    assert all(not r.requests for r in receivers.values())
    row = intake.db.alerts[out["alerts"][0]["id"]]
    assert (row["level"], row["state"], row["server"], row["told_channels"]) == (7, "recorded", "web", [])
    # and a CrowdSec ban is recorded as blocked, level 3, never pushed
    ban = intake.handle("crowdsec", [{"machine_id": "web-1", "decisions": [
        {"value": "192.0.2.9", "type": "ban", "duration": "4h", "scenario": "crowdsecurity/ssh-bf"}]}])
    assert intake.db.alerts[ban["alerts"][0]["id"]]["state"] == "blocked"
    assert intake.db.alerts[ban["alerts"][0]["id"]]["level"] == 3
    assert not receivers["ntfy"].requests


def test_a_second_alert_for_the_rule_opens_no_second_incident_and_a_failed_send_costs_no_cooldown(tmp_path, receivers):
    answers = iter([(500, {}), (201, {"data": {"id": "7"}}), (201, {"data": {"id": "8"}})])
    receivers["betterstack"].respond = lambda req: next(answers)
    clock = Clock()
    db = FakeDB(default_channels(ntfy=False, slack=False, email=False))
    intake = wired(tmp_path, receivers, db=db, clock=clock)
    posts = lambda: len(receivers["betterstack"].requests)  # noqa: E731

    first = intake.handle("wazuh", wazuh(level=11))
    assert first["channels"]["betterstack"]["status"] == "failed" and posts() == 1
    intake.handle("wazuh", wazuh(level=11))          # the failed send consumed no cooldown: this one opens it
    assert posts() == 2
    clock.now += 300
    skipped = intake.handle("wazuh", wazuh(level=11))  # inside 900 seconds: no second incident
    assert posts() == 2 and skipped["channels"]["betterstack"]["status"] == "skipped"
    clock.now += 700                                  # 1000 seconds after the incident
    intake.handle("wazuh", wazuh(level=11))
    assert posts() == 3
    body = json.loads(receivers["betterstack"].requests[1]["body"])
    assert body["call"] is False and body["push"] is True


def test_with_the_database_down_the_message_goes_out_the_event_is_spooled_and_written_once_later(tmp_path, receivers):
    db = FakeDB()
    intake = wired(tmp_path, receivers, db=db)
    assert db.channels()  # settings were read and cached while the database was up
    db.down = True
    intake.store.rows = intake.store._load_cache()  # a restart during the outage reads the disk cache
    out = intake.handle("wazuh", wazuh(level=13))
    assert out["alerts"][0]["stored"] == "spooled"
    assert len(receivers["ntfy"].requests) == 1      # told without the database
    assert not db.alerts and intake.spool.pending() == 1

    intake.handle("wazuh", wazuh(level=13, rule="5720"))  # a second event while down keeps its place
    assert intake.spool.pending() == 2
    assert intake.replay() == 0                      # still down: nothing lost, nothing written

    db.down = False
    assert intake.replay() == 2
    assert intake.replay() == 0 and intake.spool.pending() == 0
    assert list(db.alerts) == db.order and len(db.alerts) == 2
    # a duplicate delivery of the same row (a crash between write and delete) still makes one row
    first = db.alerts[out["alerts"][0]["id"]]
    db.insert_alert(first)
    assert len(db.alerts) == 2


def test_a_ladder_trip_phones_and_a_release_resolves_what_it_opened_and_treats_409_as_success(tmp_path, receivers):
    def respond(req):
        if req["path"].endswith("/resolve"):
            return 409, {"error": "already resolved"}
        return 201, {"data": {"id": "42"}}
    receivers["betterstack"].respond = respond
    intake = wired(tmp_path, receivers)

    trip = intake.handle_ladder({"event": "trip", "server": "data", "summary": "two floors tripped"})
    opened = json.loads(receivers["betterstack"].requests[0]["body"])
    assert opened["call"] is True and opened["push"] is True
    assert trip["channels"]["email"]["status"] == "sent"
    assert receivers["ntfy"].requests[0]["headers"]["Priority"] == "urgent"
    ids_file = tmp_path / "state" / "betterstack-incident-data"
    assert ids_file.read_text().split() == ["42"]

    hold = intake.handle_ladder({"event": "hold", "server": "data"})
    assert json.loads(receivers["betterstack"].requests[1]["body"])["call"] is False  # only a trip phones
    assert hold["channels"]["betterstack"]["status"] == "sent"
    assert ids_file.read_text().split() == ["42"]    # a hold leaves the trip's incident open

    release = intake.handle_ladder({"event": "release", "server": "data"})
    assert receivers["betterstack"].requests[-1]["path"].endswith("/42/resolve")
    assert release["channels"]["betterstack"]["status"] == "sent"   # 409 counted as success
    assert not ids_file.exists()


def test_a_release_timer_that_cannot_be_armed_tells_every_channel_at_urgent_priority(tmp_path, receivers):
    intake = wired(tmp_path, receivers)
    out = intake.handle_ladder({"event": "release_timer_failed", "server": "data"})
    assert {n: r["status"] for n, r in out["channels"].items()} == {n: "sent" for n in ("ntfy", "slack", "betterstack", "email")}
    assert receivers["ntfy"].requests[0]["headers"]["Priority"] == "urgent"
    ((_, context),) = [c for c in FakeSMTP.sessions[0].calls if c[0] == "starttls"]
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert [c[0] for c in FakeSMTP.sessions[0].calls] == ["starttls", "login", "send"]  # TLS before the password


def test_no_token_ever_appears_in_an_outbound_body_or_a_log_line(tmp_path, receivers, caplog):
    caplog.set_level(logging.INFO, logger="aegis.intake")
    receivers["slack"].respond = lambda req: (500, {})
    intake = wired(tmp_path, receivers)
    leaky = f"sshd: token={NTFY_TOKEN} Authorization: Bearer {BS_TOKEN} password=hunter2hunter2 hook {SLACK_SECRET}"
    intake.handle("wazuh", wazuh(level=13, log=leaky))
    intake.handle_ladder({"event": "trip", "server": "data", "summary": f"using {SMTP_PASSWORD}", "evidence": leaky})
    bodies = " ".join(r["body"] for rec in receivers.values() for r in rec.requests)
    bodies += " ".join(call[1] for s in FakeSMTP.sessions for call in s.calls if call[0] == "send")
    logs = caplog.text
    assert bodies and logs
    for secret in ALL_SECRETS + ["hunter2hunter2"]:
        assert secret not in bodies, secret
        assert secret not in logs, secret
    # the ntfy token travels only where it belongs: the Authorization header
    assert receivers["ntfy"].requests[0]["headers"]["Authorization"] == f"Bearer {NTFY_TOKEN}"


def test_the_http_door_needs_the_token_and_routes_each_detector(tmp_path, receivers):
    from http.server import ThreadingHTTPServer
    intake = wired(tmp_path, receivers)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(intake))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def post(path, payload, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(base + path, data=json.dumps(payload).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    try:
        assert post("/v1/wazuh", wazuh())[0] == 401
        assert post("/v1/wazuh", wazuh(), token="wrong")[0] == 401
        assert post("/v1/wazuh", {"nope": 1}, token=INTAKE_TOKEN)[0] == 400
        assert post("/v1/ladder", {"event": "bogus"}, token=INTAKE_TOKEN)[0] == 400
        status, body = post("/v1/falco", {"rule": "Terminal shell in container", "priority": "Critical", "hostname": "data"},
                            token=INTAKE_TOKEN)
        assert status == 200 and body["alerts"][0]["told"] == ["betterstack", "ntfy", "slack"]
        assert not intake.spool.pending() and len(intake.db.alerts) == 1
    finally:
        server.shutdown()
        server.server_close()
