"""What the one compose application must always say: profiles, pins, limits, loopback, and no Docker socket but Falco's."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "compose"
APP = COMPOSE / "aegisforge.yml"
ENV = COMPOSE / "aegisforge.example.env"
PROFILES = ("host", "edge", "core", "tune", "ntfy", "vault", "db", "console", "index")
# The sets the documents name: each profile alone, a laptop, a laptop with its extras, everything.
COMBINATIONS = [(p,) for p in PROFILES] + [("host", "edge", "core"), ("host", "edge", "core", "ntfy", "console"), PROFILES]
# The profiles a published copy of this file must be able to run: nothing in them may come from a checkout.
PUBLISHABLE = {"host", "edge", "core", "tune", "ntfy"}
needs_docker = pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")


def config(text=None, env=None, profiles=PROFILES):
    """The application as Compose itself resolves it. `text` checks an altered copy, written beside the real file."""
    path = APP
    if text is not None:
        path = COMPOSE / ".altered-for-a-test.yml"
        path.write_text(text)
    try:
        command = ["docker", "compose", "-f", str(path)] + [a for p in profiles for a in ("--profile", p)] + ["config", "--format", "json"]
        result = subprocess.run(command, capture_output=True, text=True, env=env)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)
    finally:
        if text is not None:
            path.unlink()


def problems(resolved):
    """Every way a service breaks the rules. Empty for the real file; the tests below alter one line at a time."""
    found = []
    for name, service in resolved["services"].items():
        image = service.get("image", "")
        ours = image.startswith("aegis-") and "build" in service
        if not ours and not re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image):
            found.append(f"{name}: image {image} is not pinned by tag and digest")
        if not service.get("mem_limit"):
            found.append(f"{name}: no memory limit")
        if not service.get("profiles"):
            found.append(f"{name}: in no profile, so it would start on every host")
        for port in service.get("ports", []):
            if port.get("host_ip") != "127.0.0.1":
                found.append(f"{name}: port {port.get('published')} is published on {port.get('host_ip') or 'every address'} by default")
        for volume in service.get("volumes", []):
            if "docker.sock" in str(volume.get("source", "")):
                if name != "falco":
                    found.append(f"{name}: mounts the Docker socket")
                elif not volume.get("read_only"):
                    found.append("falco: mounts the Docker socket writable")
            inside_checkout = volume.get("type") == "bind" and str(volume.get("source", "")).startswith(str(REPO))
            if inside_checkout and set(service["profiles"]) & PUBLISHABLE:
                found.append(f"{name}: mounts {volume['source']} from the checkout, so a published copy could not run it")
    return found


@needs_docker
@pytest.mark.parametrize("profiles", COMBINATIONS, ids=lambda p: "+".join(p))
def test_every_profile_and_every_documented_set_is_valid_with_no_variable_set(profiles):
    env = {"PATH": subprocess.os.environ["PATH"], "HOME": subprocess.os.environ.get("HOME", "/")}
    resolved = config(env=env, profiles=profiles)
    assert resolved["services"], profiles


@needs_docker
def test_the_application_breaks_none_of_its_rules():
    assert problems(config()) == []


@needs_docker
@pytest.mark.parametrize("old, new, complaint", [
    ("image: binwiederhier/ntfy:v2.14.0@sha256:5a051798d14138c3ecb12c038652558ab6a077e1aceeb867c151cbf5fa8451ef", "image: binwiederhier/ntfy:v2.14.0", "ntfy: image binwiederhier/ntfy:v2.14.0 is not pinned"),
    ("    mem_limit: 128m\n    command: serve", "    command: serve", "ntfy: no memory limit"),
    ('- "${AEGIS_BIND:-127.0.0.1}:8480:8480"', '- "8480:8480"', "intake: port 8480 is published on every address"),
    ('- "${AEGIS_BIND:-127.0.0.1}:8480:8480"', '- "0.0.0.0:8480:8480"', "intake: port 8480 is published on 0.0.0.0"),
    ("      - aegis-intake:/var/lib/aegisforge\n", "      - aegis-intake:/var/lib/aegisforge\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n", "intake: mounts the Docker socket"),
    ("- /var/run/docker.sock:/host/var/run/docker.sock:ro", "- /var/run/docker.sock:/host/var/run/docker.sock", "falco: mounts the Docker socket writable"),
    ("  intake:\n    profiles: [core]\n", "  intake:\n", "intake: in no profile"),
    ("      - aegis-intake:/var/lib/aegisforge\n", "      - aegis-intake:/var/lib/aegisforge\n      - ../config/crowdsec/profiles.yaml:/x:ro\n", "intake: mounts"),
])
def test_each_rule_fails_when_one_line_breaks_it(old, new, complaint):
    text = APP.read_text()
    assert text.count(old) == 1, old
    found = problems(config(text=text.replace(old, new)))
    assert any(p.startswith(complaint) for p in found), found


def test_no_variable_is_required_and_every_one_is_in_the_example_settings():
    text = APP.read_text()
    assert ":?" not in re.sub(r"#.*", "", text), "a required variable would stop hosts that never run its profile"
    used = {name for name, _ in re.findall(r"(?<!\$)\$\{([A-Z][A-Z0-9_]*)(:?-[^}]*)?\}", text)}
    in_env = set(re.findall(r"^(?:# )?([A-Z][A-Z0-9_]*)=", ENV.read_text(), re.M))
    assert used - in_env == set(), f"not in aegisforge.example.env: {sorted(used - in_env)}"
    assert in_env - used == set(), f"in aegisforge.example.env and read by nothing: {sorted(in_env - used)}"


def test_the_example_settings_hold_no_secret():
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            assert not re.search(r"(PASSWORD|SECRET|TOKEN|KEY)$", key), key
            assert not re.search(r"[A-Za-z0-9+/_-]{32,}", value), line


@needs_docker
def test_the_settings_written_into_the_file_equal_their_copies_under_deploy_config():
    configs = config()["configs"]
    strip = lambda text: [l.rstrip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    for name, path in (("crowdsec-profiles", "profiles.yaml"), ("crowdsec-notify-intake", "notifications/intake.yaml")):
        # Compose prints a literal dollar sign doubled.
        assert strip(configs[name]["content"].replace("$$", "$")) == strip((REPO / "deploy" / "config" / "crowdsec" / path).read_text()), name


def test_the_thin_images_start_from_pinned_images_and_carry_their_settings():
    for name, setting in (("wazuh-manager", "deploy/config/wazuh/ossec.conf"), ("wazuh-agent", "deploy/config/wazuh/agent.ossec.conf")):
        text = (REPO / "deploy" / "images" / f"{name}.Dockerfile").read_text()
        froms = [l for l in text.splitlines() if l.startswith("FROM ")]
        assert froms and all(re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", l) for l in froms), name
        assert f"COPY {setting} /wazuh-config-mount/etc/ossec.conf" in text, name
    agent = (REPO / "deploy" / "config" / "wazuh" / "agent.ossec.conf").read_text()
    assert '<directories realtime="yes">/host/etc</directories>' in agent and "<location>/var/log/aegisforge/falco.json</location>" in agent
