"""The alert-file checks, the weekly channel test, the weekly summary and the probe-address job."""
import datetime as dt
import json
import os
import re

import pytest
from test_intake_fakes import FakeDB, Receiver, default_channels, runtime

import betterstack_probe_addresses as probes
import page_test
import wazuh_integration
from channels.slack import Slack, post_weekly


def test_the_alert_file_checks_refuse_a_path_outside_the_pinned_pattern_and_a_symlink(tmp_path):
    pattern = re.compile(re.escape(str(tmp_path)) + r"/[\w-]+\.alert")
    real = tmp_path / "custom-1700000000-ab12.alert"
    real.write_text(json.dumps({"rule": {"id": "1"}}))
    link = tmp_path / "linked-1.alert"
    link.symlink_to(real)
    uid = os.getuid()

    assert wazuh_integration.load_alert(str(real), pattern, uid) == {"rule": {"id": "1"}}
    for bad in ("/etc/passwd", str(tmp_path) + "/../etc/shadow.alert", str(real) + "x", "relative.alert"):
        with pytest.raises(ValueError, match="pattern"):
            wazuh_integration.load_alert(bad, pattern, uid)
    with pytest.raises(ValueError, match="symlink"):
        wazuh_integration.load_alert(str(link), pattern, uid)
    with pytest.raises(ValueError, match="owned"):
        wazuh_integration.load_alert(str(real), pattern, uid + 1)
    # the shipped pattern is the integration daemon's shape and nothing else
    assert wazuh_integration.ALERT_PATH.fullmatch("/tmp/custom-notify-1-ab.alert")
    assert not wazuh_integration.ALERT_PATH.fullmatch("/tmp/../etc/x.alert")
    # and the script is fail-soft: a bad path is reported and the exit status is still 0
    assert wazuh_integration.main(["x", "/etc/passwd"]) == 0


def test_the_weekly_test_exit_code_is_a_bitmask_of_the_channels_that_failed(tmp_path):
    ntfy, slack = Receiver(), Receiver()
    try:
        db = FakeDB(default_channels(betterstack=False, email=False))
        intake = runtime(tmp_path, db=db, ntfy=ntfy, slack=slack)
        assert page_test.run(intake, out=lambda *_: None) == 0
        assert ntfy.requests[0]["headers"]["Priority"] == "low" and "TEST" in ntfy.requests[0]["headers"]["Title"]
        assert db.tests == {"ntfy": True, "slack": True}
        assert db.drills[-1]["kind"] == "channel_test" and db.drills[-1]["passed"] is True

        ntfy.respond = lambda req: (500, {})
        slack.respond = lambda req: (500, {})
        assert page_test.run(intake, out=lambda *_: None) == 1 | 2
        assert db.tests == {"ntfy": False, "slack": False} and db.drills[-1]["passed"] is False

        slack.respond = lambda req: (200, {})
        assert page_test.run(intake, out=lambda *_: None) == 1
        db.down = True                                  # the result cannot be written, the code is still right
        assert page_test.run(intake, out=lambda *_: None) == 1
    finally:
        ntfy.close()
        slack.close()


def test_the_weekly_summary_marks_the_week_only_after_a_successful_post(tmp_path):
    hook = Receiver(lambda req: (500, {}))
    try:
        intake = runtime(tmp_path, slack=hook)
        state = tmp_path / "state" / "slack-week.json"
        now = dt.datetime(2026, 12, 11, 17, 0, tzinfo=dt.timezone.utc)
        slack = intake.channels["slack"]
        assert isinstance(slack, Slack)
        with pytest.raises(Exception):
            post_weekly(slack, intake.db, {"weekly_summary": True}, state, now)
        assert not state.exists()                       # failed: the week stays open
        hook.respond = lambda req: (200, {})
        assert "posted" in post_weekly(slack, intake.db, {"weekly_summary": True}, state, now)
        assert "already" in post_weekly(slack, intake.db, {"weekly_summary": True}, state, now)
        assert len(hook.requests) == 2 and "wazuh" in hook.requests[-1]["body"]
    finally:
        hook.close()


def test_the_probe_address_job_writes_only_when_the_list_changes(tmp_path):
    first = "192.0.2.10\n192.0.2.11\n# a comment\nnot-an-address\n2001:db8::1\n192.0.2.10\n"
    assert probes.update(tmp_path, lambda: first) == "written"
    target = tmp_path / "betterstack-probes"
    assert target.read_text() == "192.0.2.10\n192.0.2.11\n2001:db8::1\n"
    stamp = target.stat().st_mtime_ns

    assert probes.update(tmp_path, lambda: "2001:db8::1\n192.0.2.11\n192.0.2.10\n") == "unchanged"  # same set, new order
    assert target.stat().st_mtime_ns == stamp

    assert probes.update(tmp_path, lambda: first + "192.0.2.12\n") == "written"
    assert "192.0.2.12" in target.read_text()

    kept = target.read_text()
    with pytest.raises(ValueError):                     # an empty download never empties the list
        probes.update(tmp_path, lambda: "<html>blocked</html>\n")
    assert target.read_text() == kept


def test_the_wazuh_integration_posts_to_the_compose_service_when_no_address_file_exists(tmp_path, monkeypatch):
    """Found by `aegis trace` on 2026-12-20: in the one compose application nothing writes the address
    file, the integration raised on reading it, and every Wazuh alert was dropped on its way to intake."""
    import json as _json
    import sys as _sys
    from pathlib import Path as _Path
    _sys.path.insert(0, str(_Path(__file__).resolve().parent))
    from test_intake_fakes import Receiver
    token = tmp_path / "intake-token"
    token.write_text("the-token\n")
    receiver = Receiver(lambda req: (200, {}))
    try:
        monkeypatch.setattr(wazuh_integration, "DEFAULT_URL", receiver.url)
        assert wazuh_integration.post({"rule": {"id": "100901"}}, tmp_path / "absent", token) == "intake answered 200"
        (tmp_path / "empty").write_text("\n")
        wazuh_integration.post({"rule": {"id": "2"}}, tmp_path / "empty", token)
        assert [r["path"] for r in receiver.requests] == ["/v1/wazuh", "/v1/wazuh"]
        assert _json.loads(receiver.requests[0]["body"]) == {"rule": {"id": "100901"}}
        # A file that names another place still wins.
        other = Receiver(lambda req: (200, {}))
        (tmp_path / "url").write_text(other.url + "/\n")
        wazuh_integration.post({"rule": {"id": "3"}}, tmp_path / "url", token)
        assert len(other.requests) == 1 and len(receiver.requests) == 2
        other.close()
    finally:
        receiver.close()
    assert wazuh_integration.DEFAULT_URL == receiver.url  # restored by monkeypatch after the test


def test_the_default_address_is_intakes_service_name_in_the_compose_file():
    import importlib
    import yaml
    from pathlib import Path as _Path
    fresh = importlib.reload(wazuh_integration)
    compose = yaml.safe_load((_Path(__file__).resolve().parents[1] / "deploy/compose/aegisforge.yml").read_text())
    assert fresh.DEFAULT_URL == "http://intake:8480" and "intake" in compose["services"]
    assert compose["services"]["intake"]["environment"]["AEGIS_INTAKE_PORT"] == "8480"


def test_the_integration_takes_an_alert_file_its_own_user_wrote_and_refuses_another_users(tmp_path):
    """Found by `aegis trace` on 2026-12-20: the manager's daemon runs as the wazuh user and writes its
    alert files as that user; the integration took only root's, so every alert was refused."""
    import os as _os
    import re as _re
    import pytest as _pytest
    real = tmp_path / "custom-aegis-1.alert"
    real.write_text('{"rule": {"id": "100901"}}')
    pattern = _re.compile(_re.escape(str(tmp_path)) + r"/[\w-]+\.alert")
    assert wazuh_integration.load_alert(str(real), pattern) == {"rule": {"id": "100901"}}, "its own user's file, with no owner named"
    with _pytest.raises(ValueError, match="not owned"):
        wazuh_integration.load_alert(str(real), pattern, owner_uid=_os.geteuid() + 12345)
