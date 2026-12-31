"""What the one compose application must always say: profiles, pins, limits, loopback, and no Docker socket but Falco's."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "compose"
APP = COMPOSE / "aegisforge.yml"
ENV = COMPOSE / "aegisforge.example.env"
PROFILES = ("host", "edge", "core", "tune", "ntfy", "pull", "ban", "index")
SERVER = COMPOSE / "aegisforge.server.yml"
SERVER_PROFILES = ("vault", "db", "console")
# The sets the documents name: each profile alone, a laptop, a laptop with its extras, everything.
COMBINATIONS = [(p,) for p in PROFILES] + [("host", "edge", "core"), ("host", "edge", "core", "ntfy"), PROFILES]
# Everything in the main file is for a consumer: nothing in it may come from a checkout.
PUBLISHABLE = set(PROFILES)
needs_docker = pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")


def config(text=None, env=None, profiles=PROFILES):
    """The application as Compose itself resolves it. `text` checks an altered copy, kept outside the checkout."""
    with tempfile.TemporaryDirectory() as scratch:
        path = APP
        if text is not None:
            path = Path(scratch) / "altered.yml"
            path.write_text(text)
        # Relative paths are read from the real file's folder whichever copy is checked.
        command = (["docker", "compose", "--project-directory", str(COMPOSE), "-f", str(path)]
                   + [a for p in profiles for a in ("--profile", p)] + ["config", "--format", "json"])
        result = subprocess.run(command, capture_output=True, text=True, env=env)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)


def problems(resolved):
    """Every way a service breaks the rules. Empty for the real file; the tests below alter one line at a time."""
    found = []
    for name, service in resolved["services"].items():
        image = service.get("image", "")
        ours = image.startswith("ghcr.io/dphipps4/aegisforge/")      # a release resolves these to digests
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
        if "build" in service:
            found.append(f"{name}: has a build section; those belong in aegisforge.build.yml")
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
    ('- { host_ip: "${AEGIS_BIND:-127.0.0.1}", published: "${AEGIS_PORT_INTAKE:-8480}", target: 8480 }', '- { published: "8480", target: 8480 }', "intake: port 8480 is published on every address"),
    ('- { host_ip: "${AEGIS_BIND:-127.0.0.1}", published: "${AEGIS_PORT_INTAKE:-8480}", target: 8480 }', '- { host_ip: "0.0.0.0", published: "8480", target: 8480 }', "intake: port 8480 is published on 0.0.0.0"),
    ("      - aegis-intake:/var/lib/aegisforge\n", "      - aegis-intake:/var/lib/aegisforge\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n", "intake: mounts the Docker socket"),
    ("- /var/run/docker.sock:/host/var/run/docker.sock:ro", "- /var/run/docker.sock:/host/var/run/docker.sock", "falco: mounts the Docker socket writable"),
    ("  intake:\n    profiles: [core]\n", "  intake:\n", "intake: in no profile"),
    ("      - aegis-intake:/var/lib/aegisforge\n", "      - aegis-intake:/var/lib/aegisforge\n      - ../config/crowdsec/profiles.yaml:/x:ro\n", "intake: mounts"),
    ("    container_name: aegis-intake\n    restart: unless-stopped\n    mem_limit: 128m\n    read_only: true\n    cap_drop:",
     "    container_name: aegis-intake\n    build: {context: ../../intake}\n    read_only: true\n    cap_drop:", "intake: has a build section"),
])
def test_each_rule_fails_when_one_line_breaks_it(old, new, complaint):
    text = APP.read_text()
    assert text.count(old) == 1, old
    found = problems(config(text=text.replace(old, new)))
    assert any(p.startswith(complaint) for p in found), found


def test_no_variable_is_required_and_every_one_is_in_the_example_settings():
    text = APP.read_text()
    assert ":?" not in re.sub(r"#.*", "", text), "a required variable would stop hosts that never run its profile"
    used = set(re.findall(r"(?<!\$)\$\{([A-Z][A-Z0-9_]*)", text))      # a default may hold a variable of its own
    used |= set(re.findall(r"(?<!\$)\$\{([A-Z][A-Z0-9_]*)", SERVER.read_text()))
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


@needs_docker
def test_the_application_can_be_published():
    """The whole point of one file: a consumer includes it by version. A dry run pushes nothing."""
    result = subprocess.run(["docker", "compose", "--dry-run", "-f", str(APP), "publish", "-y", "registry.invalid/aegisforge/compose:0.0.0-test"],
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert result.returncode == 0 and "published" in result.stdout + result.stderr, (result.stdout + result.stderr)[-600:]


def test_no_port_is_written_as_one_string():
    # Compose's publish refuses a port string that holds a variable ("expected a map or struct"); a map is accepted.
    assert not re.search(r'^\s+- "[^"\n]*:\d+:\d+"', APP.read_text(), re.M)


@needs_docker
def test_every_file_the_tuning_script_writes_lands_where_its_detector_reads():
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_tune_support import seed_lessons
    from tune import render
    services = config()["services"]
    mounts = lambda name: {v["target"]: v for v in services[name].get("volumes", []) if v.get("source") == "aegis-rules"}
    # The tuning script writes the rendered tree, as rendered, into the one rule volume.
    assert list(mounts("tune")) == ["/rules"] and not mounts("tune")["/rules"].get("read_only")
    readers = {"falco": ["falco"], "wazuh": ["wazuh-manager"], "crowdsec": ["crowdsec", "crowdsec-agent"]}
    for path in render.render_all(seed_lessons()):
        top = path.split("/")[0]
        assert top in readers, f"{path}: no detector reads the folder {top}"
        for name in readers[top]:
            assert mounts(name).get("/rules", {}).get("read_only"), f"{path}: {name} does not mount the rule volume read-only at /rules"
    assert "rules_files[]=/rules/falco" in services["falco"]["command"], "Falco is not told to load the folder the tuning script writes"
    assert "AEGIS_TUNE_RENDERED" not in APP.read_text(), "a setting nothing reads"


@needs_docker
def test_the_build_file_names_every_image_of_ours_and_nothing_else():
    services = whole()["services"]
    ours = {n for n, s in services.items() if s["image"].startswith("ghcr.io/dphipps4/aegisforge/")}
    built = {n for n, s in services.items() if "build" in s}
    assert ours == built, f"ours and not built: {sorted(ours - built)}; built and not ours: {sorted(built - ours)}"


def env_file_users(text):
    """Services in a publishable profile that read an env_file. Read from the text: Compose drops an optional, absent one."""
    body = text[text.index("\nservices:\n"):text.index("\nconfigs:\n")]
    found = []
    for block in re.split(r"\n(?=  [a-z][a-z-]*:\n)", body):
        name = re.match(r"\s*([a-z][a-z-]*):", block)
        profiles = re.search(r"^    profiles: \[([^\]]*)\]", block, re.M)
        if name and profiles and set(re.split(r",\s*", profiles.group(1))) & PUBLISHABLE and re.search(r"^    env_file:", block, re.M):
            found.append(name.group(1))
    return found


def test_no_service_a_consumer_runs_reads_an_env_file():
    # Publishing rewrites an env_file line to a file it does not ship, and the include then fails (measured 2026-12-19).
    text = APP.read_text()
    assert env_file_users(text) == []
    old = "    container_name: aegis-intake\n"
    assert text.count(old) == 1
    assert env_file_users(text.replace(old, old + "    env_file: *secrets-env\n")) == ["intake"]


def whole(env=None):
    """Every file together, as a checkout uses them."""
    files = [APP, SERVER, COMPOSE / "aegisforge.build.yml", COMPOSE / "aegisforge.server.build.yml"]
    command = (["docker", "compose"] + [a for f in files for a in ("-f", str(f))]
               + [a for p in PROFILES + SERVER_PROFILES for a in ("--profile", p)] + ["config", "--format", "json"])
    result = subprocess.run(command, capture_output=True, text=True, env=env)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@needs_docker
def test_the_server_grade_services_keep_the_same_rules_with_no_variable_set():
    env = {"PATH": subprocess.os.environ["PATH"], "HOME": subprocess.os.environ.get("HOME", "/")}
    resolved = whole(env=env)
    assert {"vault", "postgres", "console", "wazuh-indexer", "wazuh-dashboard"} <= set(resolved["services"])
    # The index profile's two services are the main file's, and this file swaps in YOUR certificates
    # and this checkout's settings: no config of the file's own, and no file of its own left over.
    for name in ("wazuh-indexer", "wazuh-dashboard"):
        assert not resolved["services"][name].get("configs"), name
        assert resolved["services"][name]["profiles"] == ["index"], name
    targets = {v["target"] for v in resolved["services"]["wazuh-indexer"]["volumes"]}
    assert "/usr/share/wazuh-indexer/config/opensearch.yml" in targets and "/usr/share/wazuh-indexer/config/certs" not in targets
    # Pins, limits, profiles, loopback and the socket rule hold for them too. Mounts from the checkout
    # and build sections are what keeps them out of the main file, so those two lines are set aside.
    # The index profile is in the main file; this file's mounts of the checkout there are its swap
    # for your own certificates and settings, so they are set aside for the two services alone.
    found = [p for p in problems(resolved) if "has a build section" not in p
             and not (p.split(":")[0] in ("wazuh-indexer", "wazuh-dashboard") and "from the checkout" in p)]
    assert found == [], found
    for name in ("vault", "postgres", "console"):
        assert set(resolved["services"][name]["profiles"]) <= set(SERVER_PROFILES), name


@needs_docker
def test_the_tuning_script_and_intake_reach_the_database_over_one_named_network():
    resolved = config(env={"PATH": subprocess.os.environ["PATH"], "HOME": subprocess.os.environ.get("HOME", "/")})
    assert resolved["networks"]["aegis-db"]["name"] == "aegisforge-db"
    # The tuning script also reaches the scanner, over a network with no route out. It has no default network.
    assert set(resolved["services"]["tune"]["networks"]) == {"aegis-db", "aegis-scan"}
    assert resolved["networks"]["aegis-scan"]["internal"] is True
    assert set(resolved["services"]["intake"]["networks"]) == {"default", "aegis-db"}
    # Run with no arguments, the tuning script installs into the rule volume.
    assert resolved["services"]["tune"]["command"][:3] == ["--once", "--install-dir", "/rules"]


@needs_docker
def test_each_detector_answers_a_candidate_and_the_tuning_script_only_reads_the_answers():
    services = config()["services"]
    mount = lambda name: next((v for v in services[name].get("volumes", []) if v.get("source") == "aegis-verdicts"), None)
    for name in ("falco", "wazuh-manager", "crowdsec"):
        assert mount(name) and mount(name)["target"] == "/verdicts" and not mount(name).get("read_only"), name
    assert mount("tune")["read_only"] and mount("crowdsec-agent") is None
    command = services["tune"]["command"]
    assert command[command.index("--candidate-dir") + 1] == "/rules/candidate"
    assert command[command.index("--verdict-dir") + 1] == "/verdicts"
    assert services["tune"]["environment"]["AEGIS_TUNE_DETECTORS"] == "falco,wazuh,crowdsec"
    # The candidate folder exists, owned by the tuning script's user, before any detector starts.
    assert "/rules/candidate" in " ".join(services["rules-init"]["entrypoint"])


def test_every_image_of_ours_starts_from_an_upstream_image_pinned_by_digest():
    files = sorted((REPO / "deploy/images").glob("*.Dockerfile"))
    assert {f.name for f in files} >= {"falco.Dockerfile", "crowdsec.Dockerfile", "wazuh-manager.Dockerfile", "wazuh-agent.Dockerfile"}
    for file in files:
        froms = re.findall(r"^FROM (\S+)", file.read_text(), re.M)
        assert froms and all(re.search(r"@sha256:[0-9a-f]{64}$", f) for f in froms), f"{file.name}: {froms}"
    # The three detectors that prove and load carry the one script that does it.
    for name in ("falco", "crowdsec", "wazuh-manager"):
        assert "aegis-rules.sh /usr/local/bin/aegis-rules" in (REPO / f"deploy/images/{name}.Dockerfile").read_text(), name


@needs_docker
def test_the_edge_agent_watches_its_log_folder_even_while_it_is_empty():
    content = config()["configs"]["crowdsec-acquis-edge"]["content"]
    assert "force_inotify: true" in content and "/logs/web/*.log" in content


@needs_docker
def test_rules_reach_another_host_by_its_own_puller_and_intake_only_reads_them():
    services = config()["services"]
    rules = lambda name: next(v for v in services[name]["volumes"] if v.get("source") == "aegis-rules")
    puller = services["rules-puller"]
    assert puller["profiles"] == ["pull"] and puller["entrypoint"] == ["python3", "/opt/aegisforge/tune/pull.py"]
    assert not rules("rules-puller").get("read_only") and rules("intake")["read_only"]
    assert puller["environment"]["AEGIS_RULES_URL"] == "http://intake:8480"
    # It publishes no port and holds no socket: nothing connects in to a host for tuning.
    assert not puller.get("ports") and all("docker.sock" not in str(v.get("source")) for v in puller["volumes"])


def test_nothing_pushes_rules_over_ssh_any_more():
    assert "class Remote" not in (REPO / "tune/install.py").read_text()
    assert "rsync" not in (REPO / "tune/install.py").read_text() + (REPO / "tune/aegis_tune.py").read_text()


@needs_docker
def test_the_consumers_own_folder_is_mounted_read_only_into_the_tuning_script():
    mount = next(v for v in config()["services"]["tune"]["volumes"] if v["target"] == "/config")
    assert mount["read_only"] is True and mount["source"] == "aegis-config", "unset, it is an empty volume of its own"
    assert not any(v["target"] == "/config" and not v.get("read_only") for s in config()["services"].values() for v in s.get("volumes", []))


def test_every_published_port_is_a_setting_with_its_old_default_so_a_product_that_uses_one_can_move_it():
    # MEASURED 2026-12-20: the first product to include this had its console on 8080, the CrowdSec
    # engine's port, and its console could not start.
    text = APP.read_text()
    ports = re.findall(r'published: "([^"]+)", target: (\d+)', text)
    assert len(ports) == 7
    for published, target in ports:
        assert re.fullmatch(r"\$\{AEGIS_PORT_[A-Z_]+:-" + target + r"\}", published), published
    assert len({p for p, _ in ports}) == 7
    env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/"), "AEGIS_PORT_CROWDSEC": "18080"}
    done = subprocess.run(["docker", "compose", "-f", str(APP), "--profile", "core", "config", "--format", "json"],
                          capture_output=True, text=True, env=env)
    if done.returncode == 0:
        services = json.loads(done.stdout)["services"]
        assert [p["published"] for p in services["crowdsec"]["ports"]] == ["18080"]
        assert [p["target"] for p in services["crowdsec"]["ports"]] == [8080]
        assert [p["published"] for p in services["intake"]["ports"]] == ["8480"]
    else:
        assert shutil.which("docker") is None or "Cannot connect" in done.stderr, done.stderr[-400:]


# ---- the ban profile: the one service that changes the host ---------------------------------
BOUNCER_START = REPO / "deploy" / "images" / "bouncer-start.sh"


@needs_docker
def test_the_bouncer_is_in_a_profile_of_its_own_with_the_hosts_network_and_one_capability():
    services = config()["services"]
    bouncer = services["bouncer"]
    assert bouncer["profiles"] == ["ban"], "it changes the host's firewall, so it never starts unasked"
    assert bouncer["network_mode"] == "host" and not bouncer.get("ports")
    assert bouncer["cap_drop"] == ["ALL"] and bouncer["cap_add"] == ["NET_ADMIN"]
    assert bouncer["read_only"] is True and not bouncer.get("privileged")
    assert "no-new-privileges:true" in bouncer["security_opt"]
    # Its key is a file in the secrets folder: nothing in its environment is one.
    assert set(bouncer["environment"]) == {"AEGIS_BAN_LAPI_URL", "AEGIS_BAN_PUBLISHED_PORTS"}
    assert [v["target"] for v in bouncer["volumes"]] == ["/run/aegisforge"] and bouncer["volumes"][0]["read_only"]
    # Nothing else in the application is on the host's network or may edit the firewall.
    for name, service in services.items():
        if name != "bouncer":
            assert service.get("network_mode") != "host" or name in {"falco", "wazuh-agent"}, name
            assert "NET_ADMIN" not in service.get("cap_add", []), name


def test_the_bouncer_is_the_pinned_program_held_to_its_releases_checksums():
    text = (REPO / "deploy" / "images" / "bouncer.Dockerfile").read_text()
    adds = re.findall(r"ADD --checksum=sha256:([0-9a-f]{64}) \\\n\s+(\S+) ", text)
    assert len(adds) == 2 and len({checksum for checksum, _ in adds}) == 2
    for _checksum, url in adds:
        assert re.fullmatch(r"https://github\.com/crowdsecurity/cs-firewall-bouncer/releases/download/v\d+\.\d+\.\d+/"
                            r"crowdsec-firewall-bouncer-linux-(amd64|arm64)\.tgz", url), url
    assert "curl" not in text and "wget" not in text, "what is fetched is fetched by ADD, against a checksum"


def start_bouncer(tmp_path, key, url="http://127.0.0.1:8080", ports=""):
    secrets = tmp_path / "secrets"
    secrets.mkdir(exist_ok=True)
    if key is not None:
        (secrets / "crowdsec-bouncer-key").write_text(key)
    conf = tmp_path / "bouncer.yaml"
    env = {"PATH": os.environ["PATH"], "AEGIS_SECRETS_DIR": str(secrets), "AEGIS_BAN_CONF": str(conf),
           "AEGIS_BAN_LAPI_URL": url, "AEGIS_BAN_WRITE_ONLY": "1", "AEGIS_BAN_WAIT_SECONDS": "1",
           "AEGIS_BAN_RULES": str(tmp_path / "rules"), "AEGIS_BAN_PUBLISHED_PORTS": ports}
    return subprocess.run(["sh", str(BOUNCER_START)], capture_output=True, text=True, env=env, timeout=20), conf


def test_the_bouncers_settings_hold_its_key_only_in_a_file_no_one_else_can_read(tmp_path):
    import yaml
    done, conf = start_bouncer(tmp_path, "abcDEF123+/=_-\n", "http://10.0.1.30:8080")
    assert done.returncode == 0, done.stderr
    assert "abcDEF123" not in done.stdout + done.stderr
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    settings = yaml.safe_load(conf.read_text())
    assert settings["api_key"] == "abcDEF123+/=_-" and settings["api_url"] == "http://10.0.1.30:8080/"
    assert settings["mode"] == "nftables" and "nftables_hooks" not in settings
    # The bouncer fills the two sets and writes no rule of its own: its rule would also drop the answers
    # to connections this host opened. The sets it fills are the ones the start script's rules read.
    for family, table, name in (("ipv4", "crowdsec", "crowdsec-blacklists"), ("ipv6", "crowdsec6", "crowdsec6-blacklists")):
        assert settings["nftables"][family]["set-only"] is True and settings["nftables"][family]["table"] == table
        assert settings[f"blacklists_{family}"] == name
    assert settings["deny_action"] == "DROP" and settings["supported_decisions_types"] == ["ban"]
    assert settings["log_mode"] == "stdout", "the root file system is read-only: it has no log file to write"


def rules_of(tmp_path, ports=""):
    done, _conf = start_bouncer(tmp_path, "abc123\n", ports=ports)
    assert done.returncode == 0, done.stderr
    return (tmp_path / "rules.ip").read_text(), (tmp_path / "rules.ip6").read_text()


def test_a_ban_refuses_what_the_banned_address_opens_and_never_the_answer_to_what_this_host_opened(tmp_path):
    """The engine also holds the community's list, some fifteen thousand addresses. CrowdSec's own rule
    drops every packet from a listed address, the answers to this host's own fetches too. Checked on a
    real kernel by tests/live/ban_rules.sh; held here to the words that make it so."""
    v4, v6 = rules_of(tmp_path)
    for text, family, table, name, kind in ((v4, "ip", "crowdsec", "crowdsec-blacklists", "ipv4_addr"),
                                            (v6, "ip6", "crowdsec6", "crowdsec6-blacklists", "ipv6_addr")):
        drops = [line.strip() for line in text.splitlines() if line.strip().endswith("drop")]
        assert len(drops) == 3
        for line in drops:
            assert line.startswith(f"{family} saddr @{name} "), line
            assert "ct direction original" in line or "ct state invalid,untracked" in line, \
                "no rule drops a packet only because of where it came from"
        assert f"table {family} {table} {{" in text and f"type {kind}" in text and "flags timeout" in text
        assert "hook input priority -10" in text and "hook forward priority -10" in text
        assert "policy drop" not in text and text.count("policy accept") == 2
        # Loaded again over a table left by a start that was killed: made, removed, made.
        assert text.startswith(f"table {family} {table}\ndelete table {family} {table}\n")
    assert "proto-dst" not in v4 + v6, "with no port named, every published port is covered"


def test_named_published_ports_are_matched_by_the_port_the_visitor_dialed(tmp_path):
    v4, v6 = rules_of(tmp_path, ports="80,443")
    for text in (v4, v6):
        forward = text.split("chain aegis-forward", 1)[1]
        assert "ct direction original meta l4proto { tcp, udp } ct original proto-dst { 80, 443 } counter drop" in forward
        # The host's own ports are refused always: the port list is for published ports only.
        assert "proto-dst" not in text.split("chain aegis-forward", 1)[0]


def test_a_port_named_twice_is_written_once(tmp_path):
    v4, _ = rules_of(tmp_path, ports="443,80,443")
    assert "proto-dst { 80, 443 } counter drop" in v4


def test_told_to_stop_while_it_waits_for_its_key_it_ends_at_once(tmp_path):
    """It is the first program in its container: a signal with no handler is thrown away, and Docker
    then kills it ten seconds later. So the handler is set before anything else."""
    import signal
    import time
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    env = {"PATH": os.environ["PATH"], "AEGIS_SECRETS_DIR": str(secrets), "AEGIS_BAN_CONF": str(tmp_path / "c"),
           "AEGIS_BAN_RULES": str(tmp_path / "rules"), "AEGIS_BAN_WAIT_SECONDS": "30"}
    waiting = subprocess.Popen(["sh", str(BOUNCER_START)], stderr=subprocess.PIPE, text=True, env=env)
    try:
        time.sleep(1.5)
        began = time.monotonic()
        waiting.send_signal(signal.SIGTERM)
        assert waiting.wait(timeout=10) == 0 and time.monotonic() - began < 5
    finally:
        if waiting.poll() is None:
            waiting.kill()
    text = BOUNCER_START.read_text()
    assert text.index("trap ") < text.index('until [ -s "$key_file" ]'), "the handler comes before the first wait"


@pytest.mark.parametrize("ports", ["80;drop", "80, 443", ",80", "80,", "80,,443", "0", "70000", "http", "80 }", "0080", "00080"])
def test_the_bouncer_refuses_a_port_list_that_would_change_its_rules(tmp_path, ports):
    done, conf = start_bouncer(tmp_path, "abc123\n", ports=ports)
    assert done.returncode == 1 and "AEGIS_BAN_PUBLISHED_PORTS" in done.stderr
    assert not conf.exists() and not (tmp_path / "rules.ip").exists()


def test_the_script_removes_its_two_tables_when_it_stops_and_when_the_bouncer_ends_by_itself():
    text = BOUNCER_START.read_text()
    tail = text.split('[ "${AEGIS_BAN_WRITE_ONLY:-}" != 1 ] || exit 0', 1)[1]
    assert "exec " not in tail, "the script stays, so it can remove the tables after the bouncer"
    assert "nft delete table ip crowdsec" in tail and "nft delete table ip6 crowdsec6" in tail
    assert text.index("trap ") < text.index("remove_tables\n") and "kill -TERM" in tail
    image = (REPO / "deploy" / "images" / "bouncer.Dockerfile").read_text()
    assert "apk add --no-cache nftables" in image


@pytest.mark.parametrize("key, url, complaint", [
    ("abc\nlog_level: debug\n", "http://127.0.0.1:8080", "must hold letters"),
    ("abc def", "http://127.0.0.1:8080", "must hold letters"),
    ("abc", "ftp://127.0.0.1:8080", "must start with http"),
    ("abc", "http://127.0.0.1:8080/ #x", "holds a character"),
])
def test_the_bouncer_refuses_a_key_or_an_address_that_would_change_its_settings(tmp_path, key, url, complaint):
    done, conf = start_bouncer(tmp_path, key, url)
    assert done.returncode == 1 and complaint in done.stderr and not conf.exists()


def test_the_bouncer_waits_for_its_key_and_says_so_once(tmp_path):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    env = {"PATH": os.environ["PATH"], "AEGIS_SECRETS_DIR": str(secrets), "AEGIS_BAN_CONF": str(tmp_path / "c"),
           "AEGIS_BAN_WRITE_ONLY": "1", "AEGIS_BAN_WAIT_SECONDS": "1"}
    waiting = subprocess.Popen(["sh", str(BOUNCER_START)], stderr=subprocess.PIPE, text=True, env=env)
    try:
        import time
        time.sleep(2.5)
        assert waiting.poll() is None, "it must wait, not fail and restart for ever"
        (secrets / "crowdsec-bouncer-key").write_text("abc123\n")
        assert waiting.wait(timeout=10) == 0
        assert waiting.stderr.read().count("waiting for it") == 1
    finally:
        if waiting.poll() is None:
            waiting.kill()


def test_the_engine_registers_the_bouncer_from_the_same_file_the_bouncer_reads():
    engine = (REPO / "deploy" / "images" / "crowdsec-start.sh").read_text()
    assert 'key_file="$secrets/crowdsec-bouncer-key"' in engine and "cscli bouncers add aegis-ban -k" in engine
    assert 'key_file="$secrets/crowdsec-bouncer-key"' in BOUNCER_START.read_text()


# ---- the index profile runs from the include alone -------------------------------------------
INDEX_SERVICES = ("wazuh-certs-init", "wazuh-indexer", "wazuh-dashboard")


@needs_docker
def test_the_index_profile_needs_nothing_from_a_checkout_and_no_certificate_made_by_hand():
    services = config(profiles=("core", "index"))["services"]
    for name in INDEX_SERVICES:
        service = services[name]
        assert service["profiles"] == ["index"], name
        assert "env_file" not in service and "build" not in service, name
        assert not [v for v in service.get("volumes", []) if v.get("type") == "bind"], f"{name}: a bind mount of a file of the checkout"
    # Its settings and the script that makes the certificates are written into the file itself.
    configs = config(profiles=("core", "index"))["configs"]
    for name in ("wazuh-certs-script", "wazuh-indexer-config", "wazuh-dashboard-config"):
        assert configs[name]["content"].strip(), name
    # The indexer and the dashboard wait for the certificates; the certificates are in the one volume
    # the manager's Filebeat already trusts.
    for name in ("wazuh-indexer",):
        assert services[name]["depends_on"]["wazuh-certs-init"]["condition"] == "service_completed_successfully"
    init_volume = [v for v in services["wazuh-certs-init"]["volumes"] if v["target"] == "/etc/aegisforge/tls"]
    assert init_volume and init_volume[0]["source"] == "aegis-tls" and not init_volume[0].get("read_only")
    assert services["wazuh-manager"]["environment"]["SSL_CERTIFICATE_AUTHORITIES"] == "/etc/aegisforge/tls/wazuh/root-ca.pem"
    # Nothing publishes the indexer, and the manager does not wait on the profile when it is off.
    assert "ports" not in services["wazuh-indexer"]
    assert {n: d["required"] for n, d in services["wazuh-manager"]["depends_on"].items()} == {"wazuh-certs-init": False, "wazuh-indexer": False}


@needs_docker
def test_core_alone_does_not_start_or_wait_for_the_index():
    services = config(profiles=("core",))["services"]
    assert not set(INDEX_SERVICES) & set(services)
    assert not any(d["required"] for d in services["wazuh-manager"].get("depends_on", {}).values())


@needs_docker
def test_the_indexer_heap_is_a_setting_whose_default_is_the_measured_one():
    env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/")}
    assert config(profiles=("index",), env=env)["services"]["wazuh-indexer"]["environment"]["OPENSEARCH_JAVA_OPTS"] == "-Xms1536m -Xmx1536m"
    env["AEGIS_INDEXER_HEAP"] = "512m"
    assert config(profiles=("index",), env=env)["services"]["wazuh-indexer"]["environment"]["OPENSEARCH_JAVA_OPTS"] == "-Xms512m -Xmx512m"


@needs_docker
def test_the_indexer_reads_its_certificates_where_its_java_security_manager_allows():
    # MEASURED: a certificate path outside the indexer's config folder stops it with an AccessControlException.
    import yaml
    services = config(profiles=("index",))["services"]
    settings = yaml.safe_load(config(profiles=("index",))["configs"]["wazuh-indexer-config"]["content"])
    # A copy in a volume of its own: AEGIS_TLS may be a named volume or a folder of the host, and a
    # mount of one folder inside it works only for a named volume.
    indexer = yaml.safe_load(APP.read_text())["services"]["wazuh-indexer"]["volumes"]
    assert "aegis-wazuh-indexer-certs:/usr/share/wazuh-indexer/config/certs:ro" in indexer
    assert not any("AEGIS_TLS" in str(mount) for mount in indexer)
    for key, value in settings.items():
        if key.endswith("_filepath"):
            assert value.startswith("/usr/share/wazuh-indexer/config/certs/"), key
    # Single node, and the settings that keep it from refusing to start or going read-only.
    assert settings["discovery.type"] == "single-node" and "cluster.initial_master_nodes" not in settings
    assert settings["cluster.routing.allocation.disk.threshold_enabled"] is False


def test_the_certificate_script_makes_what_the_indexers_settings_name(tmp_path):
    import yaml
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is not installed")
    text = APP.read_text()
    block = text[text.index("  wazuh-certs-script:\n"):text.index("  wazuh-indexer-config:\n")]
    script = "\n".join(l[6:] for l in block.splitlines()[2:]).replace("$$", "$")
    # The script writes to /etc/aegisforge/tls and chowns to user 1000; run a copy aimed at a scratch folder.
    (tmp_path / "copy").mkdir()
    script = script.replace("/etc/aegisforge/tls", str(tmp_path)).replace("/indexer-certs", str(tmp_path / "copy")).replace("install -m 0440 -o 1000 -g 1000", "install -m 0440").replace("install -m 0444 -o 1000 -g 1000", "install -m 0444")
    path = tmp_path / "script.sh"
    path.write_text(script)
    done = subprocess.run(["bash", str(path)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    folder = tmp_path / "wazuh"
    copied = {"root-ca.pem", "wazuh.indexer.pem", "wazuh.indexer-key.pem", "admin.pem", "admin-key.pem"}
    assert {p.name for p in (tmp_path / "copy").iterdir()} == copied, "the indexer gets its own five files and no other key"
    names = {"root-ca.pem", "wazuh.indexer.pem", "wazuh.indexer-key.pem", "admin.pem", "admin-key.pem",
             "wazuh.manager.pem", "wazuh.manager-key.pem", "wazuh.dashboard.pem", "wazuh.dashboard-key.pem"}
    assert {f.name for f in folder.iterdir()} == names, "and no key of the CA is left behind"
    # The subjects are the ones the indexer's own settings accept as its node and its admin.
    subject = lambda f: subprocess.run([openssl, "x509", "-in", str(folder / f), "-noout", "-subject", "-nameopt", "RFC2253"], capture_output=True, text=True).stdout.strip()
    assert subject("admin.pem") == "subject=CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
    assert subject("wazuh.indexer.pem") == "subject=CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
    settings = (REPO / "deploy/config/wazuh/wazuh-indexer.yml").read_text()
    assert "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US" in settings and "CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US" in settings
    for name in ("wazuh.indexer", "admin", "wazuh.manager", "wazuh.dashboard"):
        verified = subprocess.run([openssl, "verify", "-CAfile", str(folder / "root-ca.pem"), str(folder / f"{name}.pem")], capture_output=True, text=True)
        assert verified.returncode == 0, verified.stderr
    assert "BEGIN PRIVATE KEY" in (folder / "wazuh.indexer-key.pem").read_text(), "the indexer reads PKCS8 only"
    # A second run finds every certificate there and changes nothing.
    before = (folder / "root-ca.pem").read_bytes()
    again = subprocess.run(["bash", str(path)], capture_output=True, text=True)
    assert again.returncode == 0 and "leaving them" in again.stdout and (folder / "root-ca.pem").read_bytes() == before


@needs_docker
def test_the_indexer_and_dashboard_settings_written_into_the_file_match_their_copies_but_for_where_the_certificates_are():
    configs = config()["configs"]
    strip = lambda text: [l.rstrip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    cert_paths = lambda text: re.sub(r"/(?:usr/share/wazuh-(?:indexer/config/certs|dashboard/certs)|etc/aegisforge/tls/wazuh)/[\w.-]+", "CERT", text)
    for name, path in (("wazuh-indexer-config", "wazuh-indexer.yml"), ("wazuh-dashboard-config", "opensearch_dashboards.yml")):
        copy = (REPO / "deploy" / "config" / "wazuh" / path).read_text()
        assert [cert_paths(l) for l in strip(configs[name]["content"])] == [cert_paths(l) for l in strip(copy)], name


def test_the_manager_finds_the_indexer_by_its_name_and_stays_off_without_one(tmp_path):
    text = (REPO / "deploy" / "images" / "wazuh-manager-start.sh").read_text()
    assert "getent hosts wazuh.indexer" in text and "INDEXER_URL=https://wazuh.indexer:9200" in text
    # The Filebeat switch still follows the final value: found or empty.
    assert text.index("export INDEXER_URL=") < text.index("touch /etc/services.d/filebeat/down")
