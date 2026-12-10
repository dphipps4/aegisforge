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
