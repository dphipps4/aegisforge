"""Every command in the documents runs in a test from a clean checkout.

The four documents a newcomer follows: the quick start, the existing-product guide, the configuration
reference and the scanner's page. Each fenced `sh` block in them is a list of commands, and no command
may be of a kind this file does not know how to run: a new one fails here until it is.

Two depths, and this file says which is which:

  * ON EVERY RUN, with nothing started: each `docker compose` command is resolved by Compose itself
    with its own profiles and its services checked; each `aegis` command is run for real with Docker
    taken away, where it must say it could not run and never pass; the folder is proved; the schema is
    printed; the secrets script is run twice.
  * LIVE, when AEGIS_DOCS_LIVE=1 (it starts kernel-level Falco and takes minutes): the quick start's
    blocks are run, every one, in order, in a fresh clone of this checkout and a compose project of its
    own, and what each must print is checked.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import ROOT, docker_ok  # noqa: E402

from tune import aegis_tune  # noqa: E402

sys.path.insert(0, str(ROOT / "ops"))
import aegis_ops  # noqa: E402

DOCS = ROOT / "docs"
PAGES = ["quick-start.md", "add-to-your-product.md", "configuration.md", "scan.md"]
QUICK = ROOT / "examples" / "quick-start"
CLONE = "git clone https://github.com/dphipps4/aegisforge.git"
needs_docker = pytest.mark.skipif(not docker_ok(), reason="needs Docker to have Compose resolve the commands")
live = pytest.mark.skipif(os.environ.get("AEGIS_DOCS_LIVE") != "1" or not docker_ok(),
                          reason="set AEGIS_DOCS_LIVE=1 to run the quick start for real; it starts the detectors")


def blocks(page: str) -> list[list[str]]:
    """The commands of each fenced sh block of a page, in order."""
    text = (DOCS / page).read_text()
    return [[line for line in body.splitlines() if line.strip()] for body in re.findall(r"^```sh\n(.*?)^```", text, re.S | re.M)]


def commands() -> list[tuple[str, str]]:
    return [(page, line) for page in PAGES for block in blocks(page) for line in block]


def kind(line: str) -> str:
    if line == CLONE:
        return "clone"
    if line == "cd aegisforge/examples/quick-start":
        return "cd"
    if line.startswith("docker compose "):
        return "compose"
    if line.startswith("../../aegis "):
        return "aegis"
    if line.startswith('docker run --rm -v "$PWD/aegisforge:/config:ro" ghcr.io/dphipps4/aegisforge/tune:edge prove /config'):
        return "prove"
    return "unknown"


def test_the_documents_hold_commands_and_none_is_of_a_kind_no_test_runs():
    found = commands()
    assert len(found) >= 20 and {page for page, _ in found} == set(PAGES)
    assert [(page, line) for page, line in found if kind(line) == "unknown"] == []
    # A command shown indented, outside a fenced block, would be one no test runs.
    for page in PAGES:
        outside = re.sub(r"^```.*?^```", "", (DOCS / page).read_text(), flags=re.S | re.M)
        loose = [l for l in outside.splitlines() if re.match(r"^    \s*(\./aegis|\.\./\.\./aegis|docker |psql |git )", l)]
        assert loose == [], f"{page}: a command outside a fenced sh block: {loose}"


def test_the_quick_start_is_the_whole_walk_in_order():
    order = [kind(line) + ":" + line.split()[-1] for block in blocks("quick-start.md") for line in block]
    assert order[:2] == ["clone:https://github.com/dphipps4/aegisforge.git", "cd:aegisforge/examples/quick-start"]
    walk = [line for block in blocks("quick-start.md") for line in block]
    at = lambda words: next(i for i, line in enumerate(walk) if words in line)   # noqa: E731
    assert at("run --rm setup") < at("--profile core up -d") < at("--profile tune run --rm tune") < at("drill attack") \
        < at("report --days 1") < at("prove /config") < at("--profile scan up -d --build scan") < at("aegis scan") < at(" down")
    # From a checkout nothing can be pulled, so every command that starts a service of ours builds it.
    assert all("--build" in line for line in walk if kind(line) == "compose" and " up -d" in line)
    assert not any("--volumes" in line or " -v " in line.split("docker compose")[-1] for line in walk if kind(line) == "compose"), \
        "no command of the quick start removes a volume"


# ---- docker compose commands: resolved by Compose itself -------------------------------------------
def compose_parts(line: str) -> tuple[list[str], str, list[str]]:
    """(the profiles, the action, the services it names) of a `docker compose` command line."""
    words = shlex.split(line)[2:]
    profiles, rest = [], []
    while words:
        word = words.pop(0)
        if word == "--profile":
            profiles.append(words.pop(0))
        else:
            rest.append(word)
    action = rest[0]
    names = [w for w in rest[1:] if not w.startswith("-")]
    if action in ("run", "exec"):
        names = names[:1]          # the service; what follows is its command
    if action == "config":
        names = []
    return profiles, action, names


@needs_docker
@pytest.mark.parametrize("page, line", [c for c in commands() if kind(c[1]) == "compose"], ids=lambda v: v if v.endswith(".md") else v[15:70])
def test_each_compose_command_resolves_and_names_services_its_profiles_start(page, line):
    profiles, action, names = compose_parts(line)
    assert action in ("run", "up", "exec", "down", "config"), line
    # A service that is run or started by name is in the project whatever its profile.
    asked = profiles + (["setup"] if "setup" in names else []) + (["tune"] if "tune" in names else [])
    command = ["docker", "compose"] + [a for p in dict.fromkeys(asked) for a in ("--profile", p)] + ["config", "--format", "json"]
    done = subprocess.run(command, cwd=QUICK, capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/")})
    assert done.returncode == 0, done.stderr[-600:]
    services = json.loads(done.stdout)["services"]
    assert set(names) <= set(services), (line, sorted(services))
    if action == "up" and not names:
        assert {"falco", "wazuh-agent", "crowdsec-agent", "wazuh-manager", "crowdsec", "intake"} <= set(services)


@needs_docker
def test_the_example_includes_the_application_and_adds_only_a_stand_in_product():
    done = subprocess.run(["docker", "compose", "--profile", "host", "--profile", "edge", "--profile", "core", "--profile", "setup",
                           "config", "--format", "json"], cwd=QUICK, capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/")})
    assert done.returncode == 0, done.stderr[-600:]
    resolved = json.loads(done.stdout)
    assert resolved["name"] == "quick-start" and resolved["networks"]["aegis-db"]["name"] == "quick-start-db"
    mounts = lambda name: {v["target"]: v for v in resolved["services"][name].get("volumes", [])}   # noqa: E731
    assert mounts("intake")["/config"]["source"] == str(QUICK / "aegisforge") and mounts("intake")["/config"]["read_only"]
    assert mounts("wazuh-agent")["/host/etc"]["source"] == str(QUICK / "watched")
    assert mounts("postgres")["/run/aegisforge"]["read_only"] and not mounts("secrets")["/run/aegisforge"].get("read_only")
    assert resolved["services"]["secrets"]["network_mode"] == "none"
    text = (QUICK / "compose.yaml").read_text()
    assert "../../deploy/compose/aegisforge.yml" in text and "oci://ghcr.io/dphipps4/aegisforge/compose:" in text
    assert re.findall(r"^  (\w[\w-]*):$", text, re.M) == ["postgres", "secrets", "setup", "quick-start-db"]


# ---- aegis commands: run for real, with Docker taken away ------------------------------------------
@pytest.fixture
def no_docker(tmp_path):
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "docker").write_text("#!/bin/sh\necho 'Cannot connect to the Docker daemon' >&2\nexit 1\n")
    (stub / "docker").chmod(0o755)
    return {"PATH": f"{stub}:/usr/bin:/bin", "HOME": str(tmp_path), "AEGIS_DRILL_WAIT": "1"}


PLANNED = ("product set-login", "vault adopt-role", "product set-service")


@pytest.mark.parametrize("page, line", sorted(set(c for c in commands() if kind(c[1]) == "aegis")), ids=lambda v: v if v.endswith(".md") else v[6:])
def test_each_aegis_command_runs_and_without_docker_says_it_could_not_run_never_that_all_is_well(page, line, no_docker):
    done = subprocess.run(["sh", "-c", line], cwd=QUICK, capture_output=True, text=True, env=no_docker, timeout=120)
    said = done.stdout + done.stderr
    assert "unknown command" not in said and "usage: aegis COMMAND" not in said.split("\n")[0] or line.endswith(" help"), said[:300]
    if line.endswith(" help"):
        assert done.returncode == 0 and "drill attack" in said and "scan PATH" in said
    elif any(words in line for words in PLANNED):
        assert done.returncode == 3 and "nothing was changed" in said, said[-300:]
    else:
        assert done.returncode == 2, (line, done.returncode, said[-300:])
        assert re.search(r"could not|COULD NOT BE READ|NOT READ|INCOMPLETE", said) and "PASSED" not in said and "Nothing found" not in said


# ---- the folder, the schema, the secrets ------------------------------------------------------------
def test_the_quick_starts_folder_proves_and_the_command_names_that_folder(capsys):
    lines = [line for _page, line in commands() if kind(line) == "prove"]
    assert len(lines) >= 3 and (QUICK / "aegisforge" / "lessons" / "database.yaml").is_file()
    assert aegis_tune.main(["prove", str(QUICK / "aegisforge")]) == 0
    assert "PROVED: 1 lessons, 0 rule files, 2 samples" in capsys.readouterr().out


def test_removing_the_lessons_narrowing_fails_the_proof(tmp_path, capsys):
    # The proof can fail: a lesson that quiets every program in the container hides its own look-alike.
    folder = tmp_path / "aegisforge"
    shutil.copytree(QUICK / "aegisforge", folder)
    path = folder / "lessons" / "database.yaml"
    assert ", proc_in: [pg_isready]" in path.read_text()
    path.write_text(path.read_text().replace(", proc_in: [pg_isready]", ""))
    assert aegis_tune.main(["prove", str(folder)]) == 1
    assert "our-database-health-check" in capsys.readouterr().out


def test_the_tuning_image_prints_the_tables_for_a_consumer_with_no_checkout(capsys):
    assert aegis_tune.main(["schema"]) == 0
    out = capsys.readouterr().out
    assert [m for m in re.findall(r"^-- ==== (\S+) ====$", out, re.M)] == ["schema.sql", "roles.sql", "seed_tuning.sql"]
    for name in aegis_tune.SCHEMA_FILES:
        assert (ROOT / "db" / name).read_text().rstrip() in out
    assert "COPY db/schema.sql db/roles.sql db/seed_tuning.sql /opt/aegisforge/db/" in (ROOT / "deploy" / "tune.Dockerfile").read_text()
    assert any("tune schema" in line for _page, line in commands())


def test_the_secrets_step_makes_every_file_once_and_never_prints_a_value(tmp_path):
    env = {"PATH": "/usr/bin:/bin", "AEGIS_SECRETS_DIR": str(tmp_path)}
    first = subprocess.run(["sh", str(QUICK / "setup" / "secrets.sh")], capture_output=True, text=True, env=env)
    assert first.returncode == 0, first.stderr
    names = {p.name for p in tmp_path.iterdir()}
    assert {"tune-db", "intake-db", "intake-token", "wazuh-enroll-password", "crowdsec-agent-password", "rules-token",
            "hook-secret", "postgres-password"} <= names
    before = {p.name: p.read_text() for p in tmp_path.iterdir()}
    assert all(len(v.strip()) >= 40 for n, v in before.items()) and len(set(before.values())) == len(before)
    assert before["tune-db"] == f"postgresql://svc_tune:{before['tune-db-password']}@postgres:5432/aegis\n"
    second = subprocess.run(["sh", str(QUICK / "setup" / "secrets.sh")], capture_output=True, text=True, env=env)
    assert {p.name: p.read_text() for p in tmp_path.iterdir()} == before, "a second run changed a secret"
    assert "8 made" in first.stdout and "0 made" in second.stdout
    for value in before.values():
        assert value.strip() not in first.stdout + first.stderr + second.stdout + second.stderr


def test_the_tables_step_asks_for_the_first_run_only_when_there_has_never_been_one():
    text = (QUICK / "setup" / "tables.sh").read_text()
    assert "where not exists (select 1 from aegis.tuning_run)" in text and "ON_ERROR_STOP=1" in text
    assert "PGPASSWORD=\"$(cat $secrets/postgres-password)\"" in text and "echo \"$PGPASSWORD" not in text


# ---- the configuration reference ----------------------------------------------------------------------
def test_the_configuration_page_and_the_example_settings_file_name_the_same_variables_with_the_same_defaults():
    env = {}
    for line in (ROOT / "deploy" / "compose" / "aegisforge.example.env").read_text().splitlines():
        match = re.match(r"^#?\s?([A-Z][A-Z0-9_]+)=(.*)$", line)
        if match:
            env[match.group(1)] = match.group(2)
    page = (DOCS / "configuration.md").read_text().split("## The profiles")[0]
    table = {name: default for name, default in re.findall(r"^\| `([A-Z][A-Z0-9_]+)` \| (.*?) \|", page, re.M)}
    assert set(table) == set(env), (sorted(set(env) - set(table)), sorted(set(table) - set(env)))
    for name, default in env.items():
        assert table[name] == (f"`{default}`" if default else "(empty)"), name


def test_every_profile_the_application_has_is_on_the_configuration_page_and_every_setting_of_the_command():
    import yaml
    page = (DOCS / "configuration.md").read_text()
    profiles = set()

    class Compose(yaml.SafeLoader):
        """Reads the tags Compose adds (!reset, !override) as the plain values they wrap."""
    Compose.add_multi_constructor("!", lambda loader, suffix, node: loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node))
    for name in ("aegisforge.yml", "aegisforge.server.yml"):
        for service in yaml.load((ROOT / "deploy" / "compose" / name).read_text(), Loader=Compose)["services"].values():
            profiles |= set(service.get("profiles", []))
    assert all(f"`{p}`" in page for p in profiles), sorted(p for p in profiles if f"`{p}`" not in page)
    read = set(re.findall(r'get\("(AEGIS_[A-Z_]+)"', (ROOT / "ops" / "aegis_ops.py").read_text() + (ROOT / "ops" / "aegis_scan.py").read_text()))
    assert read and all(f"`{name}`" in page for name in read), sorted(n for n in read if f"`{n}`" not in page)


def test_the_documents_point_only_at_files_that_exist():
    for page in PAGES + ["README.md"]:
        text = (DOCS / page).read_text()
        for target in re.findall(r"\]\(([a-z0-9-]+\.md)\)", text):
            assert (DOCS / target).is_file(), f"{page} links to {target}, which does not exist"
        for path in re.findall(r"`((?:examples|scan|deploy|tests|db)/[A-Za-z0-9_./-]+)`", text):
            assert (ROOT / path).exists(), f"{page} names {path}, which does not exist"


# ---- the command finds its folders by itself ------------------------------------------------------------
def test_the_drill_reads_the_watched_folder_and_the_web_logs_from_the_running_containers():
    mounts = {"aegis-wazuh-agent": [{"Type": "bind", "Source": "/host_mnt/Users/someone/product/watched", "Destination": "/host/etc"}],
              "aegis-crowdsec-agent": [{"Type": "volume", "Name": "product_aegis-web-logs", "Source": "/var/lib/docker/volumes/x/_data",
                                        "Destination": "/logs/web"}]}

    def run(argv, timeout):
        return (0, json.dumps(mounts[argv[-1]]) + "\n") if argv[-1] in mounts else (1, "no such container")
    stack = aegis_ops.Stack(env={}, run=run)
    assert str(stack.watched) == "/Users/someone/product/watched" and stack.web_logs == "product_aegis-web-logs"
    told = aegis_ops.Stack(env={"AEGIS_WATCHED_ETC": "/srv/etc", "AEGIS_WEB_LOGS": "/var/log/nginx"}, run=run)
    assert str(told.watched) == "/srv/etc" and told.web_logs == "/var/log/nginx"
    alone = aegis_ops.Stack(env={}, run=lambda argv, timeout: (1, ""))
    assert str(alone.watched) == "/etc" and alone.web_logs == ""


# ---- live: the quick start, every block, in a fresh clone -------------------------------------------
@live
def test_the_quick_start_runs_from_a_clean_checkout(tmp_path):
    assert subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip() == "", \
        "commit first: the clone is of what is committed"
    project = f"quick-start-{uuid.uuid4().hex[:6]}"
    env = {**os.environ, "COMPOSE_PROJECT_NAME": project, "AEGIS_DRILL_WAIT": "240"}
    said: dict[str, str] = {}

    def run(block: list[str], cwd: Path, timeout: int = 1500) -> str:
        done = subprocess.run(["bash", "-euo", "pipefail", "-c", "\n".join(block)], cwd=cwd, capture_output=True, text=True,
                              env=env, timeout=timeout)
        out = done.stdout + done.stderr
        assert done.returncode == 0, f"{block}\nexit {done.returncode}\n{out[-1500:]}"
        return out

    walk = blocks("quick-start.md")
    assert walk[0] == [CLONE, "cd aegisforge/examples/quick-start"]
    subprocess.run(["git", "clone", "-q", "--local", str(ROOT), str(tmp_path / "aegisforge")], check=True)
    cwd = tmp_path / "aegisforge" / "examples" / "quick-start"
    try:
        for block in walk[1:]:
            key = block[-1]
            if "--profile tune run --rm tune" in key or "drill attack" in key:
                # The detectors need a moment to be up before they are asked to test rules or to answer.
                deadline = 60
                while deadline and subprocess.run(["docker", "exec", "aegis-wazuh-manager", "test", "-s", "/var/ossec/logs/ossec.log"],
                                                  capture_output=True).returncode != 0:
                    subprocess.run(["sleep", "3"])
                    deadline -= 1
                subprocess.run(["sleep", "45"])
            said[key] = run(block, cwd)
        text = lambda words: next(v for k, v in said.items() if words in k)   # noqa: E731
        assert "starter lessons are in the database aegis" in text("run --rm setup")
        assert re.search(r"run [0-9a-f-]{36}: installed", text("--profile tune run --rm tune"))
        assert "PASSED: every detector answered." in text("drill attack")
        assert "Every source was read." in text("report --days 1") and "NOBODY was told" in text("report --days 1")
        assert "Nothing found: 1 file read" in text("aegis scan")
    finally:
        subprocess.run(["docker", "compose", "--profile", "host", "--profile", "edge", "--profile", "core", "--profile", "scan",
                        "--profile", "tune", "--profile", "setup", "down"], cwd=cwd, env=env, capture_output=True, timeout=300)
