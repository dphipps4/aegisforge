"""The three server-role files are wrappers over the one application: each starts the set it used to
define, publishes nothing on every address (but nginx's 80 and 443), and runs only pinned images."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "compose"
ENV = COMPOSE / "example.env"
pytestmark = pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")

# Each role is a set of the one application's profiles, plus (on the web server) the deployment's own two.
ROLES = {"security": ({"host", "core", "ntfy", "vault", "index"}, set()),
         "data": ({"host", "db", "pull"}, set()),
         "web": ({"host", "edge", "pull", "console"}, {"nginx", "demo"})}
ADDRESS = {"security": "10.0.1.30", "data": "10.0.1.20", "web": "10.0.1.10"}


def rendered(*files, profiles=(), bind=None):
    command = ["docker", "compose"]
    for name in files:
        command += ["-f", str(COMPOSE / name)]
    for profile in profiles:
        command += ["--profile", profile]
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin", "HOME": str(Path.home())}
    if bind:
        env["AEGIS_BIND"] = bind            # the shell wins over the env file, as on a server's own file
    done = subprocess.run(command + ["--env-file", str(ENV), "config", "--format", "json"], capture_output=True, text=True, env=env)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)["services"]


@pytest.fixture(scope="module")
def application():
    return rendered("aegisforge.yml", "aegisforge.server.yml", profiles=["*"])


@pytest.mark.parametrize("role", ROLES)
def test_a_role_starts_exactly_the_services_of_its_profiles(role, application):
    profiles, own = ROLES[role]
    expected = {name for name, service in application.items() if set(service.get("profiles", [])) & profiles} | own
    assert set(rendered(f"{role}.yml")) == expected
    assert "tune" not in expected, "the tuning script runs when asked, it is never resident"


def test_the_tuning_script_can_still_be_asked_for_on_the_security_server():
    assert "tune" in rendered("security.yml", profiles=["tune"])


@pytest.mark.parametrize("role", ROLES)
def test_a_role_defines_no_service_of_its_own_but_the_web_servers_two(role):
    text = (COMPOSE / f"{role}.yml").read_text()
    own = set(re.findall(r"^  ([a-z][a-z0-9-]*):$", text, re.M))
    assert own == ROLES[role][1], f"{role}.yml defines {own}: a wrapper defines nothing the application has"
    for name in re.findall(r"^  ([a-z][a-z0-9-]*):$", (COMPOSE / "roles" / f"{role}.yml").read_text(), re.M):
        body = (COMPOSE / "roles" / f"{role}.yml").read_text().split(f"  {name}:\n")[1].split("\n  ")[0]
        assert body.strip() == "profiles: !reset []", f"roles/{role}.yml changes more than {name}'s profiles"


@pytest.mark.parametrize("role", ROLES)
def test_a_role_publishes_only_on_its_private_or_administration_address(role):
    published = {(port.get("host_ip", "0.0.0.0"), str(port["published"]))
                 for service in rendered(f"{role}.yml", bind=ADDRESS[role]).values() for port in service.get("ports", [])}
    everywhere = {port for address, port in published if address in ("0.0.0.0", "", "::")}
    assert everywhere == ({"80", "443"} if role == "web" else set()), f"{role} publishes {everywhere} on every address"
    assert {address for address, _ in published} <= {ADDRESS[role], "100.64.0.30", "127.0.0.1", "0.0.0.0"}


def test_postgres_is_on_the_data_servers_private_address_under_the_name_the_ladder_uses():
    postgres = rendered("data.yml", bind=ADDRESS["data"])["postgres"]
    assert [(p["host_ip"], str(p["published"])) for p in postgres["ports"]] == [("10.0.1.20", "5432")]
    assert postgres["container_name"] == "aegis-postgres"       # the ladder execs into this name


@pytest.mark.parametrize("role", ROLES)
def test_every_image_a_role_runs_is_pinned_by_digest_or_is_ours(role):
    for name, service in rendered(f"{role}.yml").items():
        image = service["image"]
        ours = image.startswith(("ghcr.io/dphipps4/aegisforge/", "aegis-"))     # ours: a signed release, or built here
        assert ours or re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), f"{role}: {name} runs {image}, not pinned by digest"


@pytest.mark.parametrize("role", ["data", "web"])
def test_a_server_that_is_not_the_security_server_pulls_its_rules_and_cannot_write_anyone_elses(role):
    services = rendered(f"{role}.yml")
    assert services["rules-puller"]["environment"]["AEGIS_RULES_URL"] == "http://10.0.1.30:8480"
    assert "intake" not in services and "tune" not in services
    assert "rules-puller" not in rendered("security.yml"), "the security server writes its own rules"


def test_the_rendered_settings_give_each_role_its_own_address_and_the_security_servers(tmp_path):
    """`aegis render` writes each role's env file; with it, and nothing from the shell, the wrapper
    publishes on that server's own private address and reaches the security server for the rest."""
    import sys
    sys.path.insert(0, str(REPO / "deploy" / "cli"))
    import render
    files = render.render({"network": {"web": "10.0.1.10", "data": "10.0.1.20", "security": "10.0.1.30"}})
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin", "HOME": str(Path.home())}
    for role, own in ADDRESS.items():
        (tmp_path / f"{role}.env").write_text(files[f"{role}.env"])
        done = subprocess.run(["docker", "compose", "-f", str(COMPOSE / f"{role}.yml"), "--env-file", str(tmp_path / f"{role}.env"),
                               "config", "--format", "json"], capture_output=True, text=True, env=env)
        assert done.returncode == 0, done.stderr
        services = json.loads(done.stdout)["services"]
        addresses = {port["host_ip"] for service in services.values() for port in service.get("ports", []) if port.get("host_ip")}
        assert addresses <= {own, "100.64.0.30", "127.0.0.1", "0.0.0.0"} and (own in addresses or role == "web"), (role, addresses)
        if role != "security":
            assert services["rules-puller"]["environment"]["AEGIS_RULES_URL"] == "http://10.0.1.30:8480"
            agent = services["wazuh-agent"]["environment"]
            assert (agent["WAZUH_AGENT_NAME"], agent["WAZUH_MANAGER_SERVER"]) == (role, "10.0.1.30")
    web = json.loads(subprocess.run(["docker", "compose", "-f", str(COMPOSE / "web.yml"), "--env-file", str(tmp_path / "web.env"),
                                     "config", "--format", "json"], capture_output=True, text=True, env=env).stdout)["services"]
    assert any(v.get("source") == "/var/log/aegisforge/nginx" and v["target"] == "/logs/web" for v in web["crowdsec-agent"]["volumes"]), \
        "the web-log reader must read the folder nginx writes"
