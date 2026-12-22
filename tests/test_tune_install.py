"""The installers: copy by checksum, reload only what changed, always clear the deploy marker."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import seed_lessons  # noqa: E402

from tune import install, render  # noqa: E402

FILES = render.render_all(seed_lessons())


def test_local_directory_writes_every_file_the_first_time_and_nothing_the_second(tmp_path):
    installer = install.LocalDirectory(tmp_path)
    first = installer.install(FILES)
    assert sorted(first["changed"]) == sorted(FILES) and first["unchanged"] == []
    assert (tmp_path / "wazuh/local_rules.xml").read_text() == FILES["wazuh/local_rules.xml"]
    stamps = {p: (tmp_path / p).stat().st_mtime_ns for p in FILES}
    time.sleep(0.02)
    second = installer.install(FILES)
    assert second["changed"] == [] and sorted(second["unchanged"]) == sorted(FILES)
    assert {p: (tmp_path / p).stat().st_mtime_ns for p in FILES} == stamps, "an identical file is never rewritten"


def test_local_directory_rewrites_only_the_file_whose_content_changed(tmp_path):
    installer = install.LocalDirectory(tmp_path)
    installer.install(FILES)
    changed = dict(FILES, **{"falco/aegis_overrides.yaml": FILES["falco/aegis_overrides.yaml"] + "# more\n"})
    assert installer.install(changed)["changed"] == ["falco/aegis_overrides.yaml"]
    assert not list(tmp_path.rglob("*.part"))


class Fake:
    """Records every command; fails the ones a test names; rsync reports a changed file unless told not to."""

    def __init__(self, fail_on=None, rsync_changes=True):
        self.calls, self.fail_on, self.rsync_changes = [], fail_on or (lambda argv: False), rsync_changes

    def __call__(self, argv):
        self.calls.append(argv)
        if self.fail_on(argv):
            return 1, "boom"
        if argv[0] == "rsync":
            return 0, (">f.st...... x\n" if self.rsync_changes else "")
        return 0, ""

    def remote_commands(self, role_host):
        return [argv[-1] for argv in self.calls if argv[0] == "ssh" and any(role_host in a for a in argv)]


HOSTS = {"web": "web.example.invalid", "data": "data.example.invalid", "security": "security.example.invalid"}


def test_local_directory_removes_a_file_no_longer_rendered_and_nothing_that_is_not_ours(tmp_path):
    # Measured 2026-12-19: a CrowdSec lesson switched off stayed in force, because its parser file stayed.
    installer = install.LocalDirectory(tmp_path)
    retired = "crowdsec/parsers/s02-enrich/aegis-a-lesson-since-switched-off.yaml"
    installer.install({**FILES, retired: "name: retired\n"})
    (tmp_path / "candidate/abc").mkdir(parents=True)
    (tmp_path / "candidate/abc/READY").write_text("")
    (tmp_path / "falco/aegis_overrides.yaml.part").write_text("half written")
    again = installer.install(FILES)
    assert again["removed"] == [retired] and not (tmp_path / retired).exists()
    assert (tmp_path / "candidate/abc/READY").is_file(), "the candidate folder is not the installer's to clean"
    assert (tmp_path / "falco/aegis_overrides.yaml.part").is_file()
    assert again["changed"] == [] and sorted(again["unchanged"]) == sorted(FILES)
    assert installer.install(FILES)["removed"] == []


def test_remote_plan_sends_falco_everywhere_and_the_rest_to_the_security_server():
    plan = install.Remote(HOSTS, runner=Fake()).plan(FILES)
    assert set(plan) == {"web", "data", "security"}
    assert set(plan["security"]) == {"falco", "crowdsec", "wazuh"}
    assert set(plan["web"]) == {"falco", "crowdsec"} and plan["web"]["crowdsec"] == ["crowdsec/web-bans.json"]
    assert not any(p.startswith("wazuh/") for p in plan["data"].get("crowdsec", []) + plan["data"]["falco"])


def test_remote_sets_the_marker_first_copies_by_checksum_reloads_and_clears_the_marker():
    fake = Fake()
    result = install.Remote(HOSTS, user="tuner", runner=fake).install(FILES)
    for host in HOSTS.values():
        commands = fake.remote_commands(host)
        assert commands[0] == f"touch {install.MARKER}" and commands[-1] == f"rm -f {install.MARKER}"
    assert "docker exec aegis-wazuh-manager /var/ossec/bin/wazuh-control restart" in fake.remote_commands(HOSTS["security"])
    assert "docker kill --signal=SIGHUP aegis-falco" in fake.remote_commands(HOSTS["web"])
    rsyncs = [a for a in fake.calls if a[0] == "rsync"]
    assert rsyncs and all("-rlc" in a and "--relative" in a for a in rsyncs)
    assert all(any(x.startswith("tuner@") for x in a) for a in fake.calls)
    assert result["changed"] and set(result["servers"]) == {"web", "data", "security"}


def test_remote_uses_one_ssh_session_per_server():
    fake = Fake()
    install.Remote(HOSTS, runner=fake).install(FILES)
    for host in HOSTS.values():
        paths = {x for a in fake.calls if a[0] == "ssh" and any(host in y for y in a) for x in a if x.startswith("ControlPath=")}
        assert len(paths) == 1, host
    assert all("ControlMaster=auto" in a for a in fake.calls if a[0] == "ssh")


def test_remote_reloads_nothing_when_rsync_changed_nothing():
    fake = Fake(rsync_changes=False)
    result = install.Remote(HOSTS, runner=fake).install(FILES)
    assert result["changed"] == []
    assert not any("kill" in c or "wazuh-control" in c or "kill -HUP" in c
                   for h in HOSTS.values() for c in fake.remote_commands(h))


def test_remote_stops_at_a_failed_server_clears_its_marker_and_names_it():
    fake = Fake(fail_on=lambda a: a[0] == "rsync" and any("security.example.invalid" in x for x in a))
    with pytest.raises(install.InstallError) as error:
        install.Remote(HOSTS, runner=fake).install(FILES)
    assert "security: rsync of the falco files failed" in str(error.value) and "servers already done: data" in str(error.value)
    assert f"rm -f {install.MARKER}" in fake.remote_commands(HOSTS["security"])
    assert not any(HOSTS["web"] in " ".join(a) for a in fake.calls), "later servers stay on their previous files"


def test_remote_does_not_copy_anything_when_the_marker_cannot_be_set():
    fake = Fake(fail_on=lambda a: a[0] == "ssh" and a[-1].startswith("touch"))
    with pytest.raises(install.InstallError):
        install.Remote(HOSTS, runner=fake).install(FILES)
    assert not any(a[0] == "rsync" for a in fake.calls)
