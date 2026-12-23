"""The ladder reaches the data server from a container: the installer run for real against a
stand-in host root, with `chroot` replaced by a recorder, and the active response that asks for it."""
import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "deploy/images/ladder-install.sh"
ASK = ROOT / "deploy/images/aegis-ladder-ar.sh"
COMPOSE = yaml.safe_load((ROOT / "deploy/compose/aegisforge.yml").read_text())
TRIGGER = "var/lib/aegisforge/ladder-trigger"


@pytest.fixture
def host(tmp_path):
    """A host root with systemd's own folders, the image's ladder, a secrets folder, and a `chroot` that
    records what the host would have been asked to run."""
    for folder in ("host/etc/systemd/system", "host/run/systemd/system", "image", "config", "secrets", "bin"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "image/aegis-ladder").write_text("#!/bin/bash\necho the ladder\n")
    (tmp_path / "secrets/intake-token").write_text("tok-123\n")
    recorder = tmp_path / "bin/chroot"
    recorder.write_text(f'#!/bin/sh\nshift\necho "$*" >> {tmp_path}/asked\ncase " $AEGIS_FAIL " in *" $1 "*) exit 1;; esac\n')
    recorder.chmod(recorder.stat().st_mode | stat.S_IXUSR)
    return tmp_path


def run(host, *args, **env):
    full = {"PATH": f"{host}/bin:{os.environ['PATH']}", "AEGIS_HOST_ROOT": str(host / "host"), "AEGIS_LADDER_SOURCE": str(host / "image"),
            "AEGIS_CONFIG_DIR": str(host / "config"), "AEGIS_SECRETS_DIR": str(host / "secrets"), "AEGIS_FAIL": "", **env}
    return subprocess.run(["bash", str(INSTALL), *args], capture_output=True, text=True, env=full, timeout=60)


def asked(host):
    return (host / "asked").read_text().splitlines() if (host / "asked").exists() else []


def test_install_places_the_ladder_its_watcher_and_its_token_and_starts_the_watcher(host):
    done = run(host)
    assert done.returncode == 0, done.stdout + done.stderr
    ladder = host / "host/usr/local/sbin/aegis-ladder"
    assert ladder.read_text().endswith("echo the ladder\n") and stat.S_IMODE(ladder.stat().st_mode) == 0o750
    token = host / "host/etc/aegisforge/ladder-intake-token"
    assert token.read_text() == "tok-123\n" and stat.S_IMODE(token.stat().st_mode) == 0o600
    assert stat.S_IMODE((host / "host" / TRIGGER).stat().st_mode) == 0o700
    path_unit = (host / "host/etc/systemd/system/aegisforge-ladder-trip.path").read_text()
    service = (host / "host/etc/systemd/system/aegisforge-ladder-trip.service").read_text()
    assert f"PathExists=/{TRIGGER}/trip" in path_unit
    # One request is one trip: the request is taken before the ladder runs.
    assert service.index(f"ExecStartPre=/bin/rm -f /{TRIGGER}/trip") < service.index("ExecStart=/usr/local/sbin/aegis-ladder trip")
    assert asked(host) == ["systemctl daemon-reload", "systemctl enable --now aegisforge-ladder-trip.path"]


def test_the_settings_are_the_folders_own_then_the_hosts_then_two_lines_from_the_variables(host):
    conf = host / "host/etc/aegisforge/ladder.conf"
    run(host, AEGIS_LADDER_SERVER="vault-1", AEGIS_LADDER_PRIVATE_CIDR="10.9.0.0/16")
    text = conf.read_text()
    assert "SERVER=vault-1\n" in text and "PRIVATE_CIDR=10.9.0.0/16\n" in text
    assert text.count("INTAKE_TOKEN_FILE=/etc/aegisforge/ladder-intake-token") == 1
    conf.write_text("SERVER=by-hand\nINTAKE_TOKEN_FILE=/elsewhere\n")
    assert "left as it is" in run(host).stdout
    assert conf.read_text() == "SERVER=by-hand\nINTAKE_TOKEN_FILE=/elsewhere\nINTAKE_URL=http://127.0.0.1:8480\n"
    (host / "config/ladder.conf").write_text("SERVER=from-the-folder\nKEEP_OPEN=10.0.0.2:5432\n")
    assert "your folder's ladder.conf" in run(host).stdout
    assert conf.read_text() == ("SERVER=from-the-folder\nKEEP_OPEN=10.0.0.2:5432\nINTAKE_TOKEN_FILE=/etc/aegisforge/ladder-intake-token\n"
                                "INTAKE_URL=http://127.0.0.1:8480\n")
    run(host)                                                    # twice is the same as once
    assert conf.read_text().count("INTAKE_TOKEN_FILE=") == 1


def test_a_host_without_systemd_is_told_so_and_nothing_is_written(host):
    (host / "host/run/systemd/system").rmdir()
    done = run(host)
    assert done.returncode == 1 and "does not run systemd" in done.stdout
    assert not (host / "host/usr/local/sbin").exists() and asked(host) == []


def test_a_systemd_that_does_not_answer_fails_the_install_and_says_what_is_missing(host):
    done = run(host, AEGIS_FAIL="systemctl")
    assert done.returncode == 1 and "nothing watches the trigger yet" in done.stdout


def test_without_a_token_it_installs_and_says_nobody_will_be_told(host):
    (host / "secrets/intake-token").unlink()
    done = run(host)
    assert done.returncode == 0 and "tell nobody" in done.stdout
    assert not (host / "host/etc/aegisforge/ladder-intake-token").exists()


def test_remove_releases_first_then_takes_out_everything_but_the_settings(host):
    run(host)
    (host / "asked").unlink()
    done = run(host, "remove")
    assert done.returncode == 0, done.stdout + done.stderr
    assert asked(host)[:2] == ["/usr/local/sbin/aegis-ladder release", "systemctl disable --now aegisforge-ladder-trip.path"]
    assert asked(host)[-1] == "systemctl daemon-reload"
    left = sorted(str(p.relative_to(host / "host")) for p in (host / "host").rglob("*") if p.is_file())
    assert left == ["etc/aegisforge/ladder.conf"]
    assert not (host / "host" / TRIGGER).exists()


def test_the_active_response_leaves_one_empty_file_and_never_fails(tmp_path):
    trigger = tmp_path / "trigger"
    trigger.mkdir()
    env = {"PATH": os.environ["PATH"], "AEGIS_LADDER_TRIGGER_DIR": str(trigger)}
    done = subprocess.run(["sh", str(ASK)], input='{"command":"add"}\n', capture_output=True, text=True, env=env, timeout=30)
    assert done.returncode == 0 and (trigger / "trip").read_text() == ""
    # Every host but the data server: no folder to write to, and the response still ends well.
    env["AEGIS_LADDER_TRIGGER_DIR"] = str(tmp_path / "absent")
    assert subprocess.run(["sh", str(ASK)], input="{}", capture_output=True, text=True, env=env, timeout=30).returncode == 0


def test_the_ladder_profile_is_one_run_once_service_that_is_never_on_by_default():
    service = COMPOSE["services"]["ladder-install"]
    assert service["profiles"] == ["ladder"] and service["restart"] == "no" and service["network_mode"] == "none"
    assert "/:/host" in service["volumes"]
    assert service["pid"] == "host", "without it the host's systemd does not answer the installer"
    assert service["image"] == COMPOSE["services"]["wazuh-agent"]["image"], "the ladder ships in the agent's image: no new package"
    others = [name for name, s in COMPOSE["services"].items() if name != "ladder-install" and "/:/host" in (s.get("volumes") or [])]
    assert others == [], "only the installer mounts the host's root"


def test_the_agent_can_ask_only_through_the_trigger_folder_and_by_default_nobody_watches_it():
    mounts = COMPOSE["services"]["wazuh-agent"]["volumes"]
    assert "${AEGIS_LADDER_TRIGGER:-aegis-ladder-trigger}:/var/lib/aegisforge/ladder-trigger" in mounts
    assert "aegis-ladder-trigger" in COMPOSE["volumes"]
    assert "privileged" not in COMPOSE["services"]["wazuh-agent"] and "pid" not in COMPOSE["services"]["wazuh-agent"]


def test_the_agents_image_carries_the_ladder_its_installer_and_the_response_the_manager_names():
    dockerfile = (ROOT / "deploy/images/wazuh-agent.Dockerfile").read_text()
    for line in ("ladder/aegis-ladder /opt/aegisforge/ladder/aegis-ladder", "deploy/images/ladder-install.sh /usr/local/bin/ladder-install",
                 "deploy/images/aegis-ladder-ar.sh /var/ossec/active-response/bin/aegis-ladder-ar"):
        assert line in dockerfile
    manager = (ROOT / "deploy/config/wazuh/ossec.conf").read_text()
    assert "<executable>aegis-ladder-ar</executable>" in manager and "<rules_id>100910,100911</rules_id>" in manager
