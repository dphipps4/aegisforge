"""The aegis command: help, unknown commands, the planned commands, render, setup and check."""
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
AEGIS = str(REPO / "aegis")
EXAMPLE = REPO / "deploy" / "aegisforge.example.yaml"


def aegis(*args, env=None, stdin=None):
    return subprocess.run([AEGIS, *args], capture_output=True, text=True, input=stdin, env={**os.environ, **(env or {})})


# ---- dispatch -------------------------------------------------------------------------------
def test_help_and_no_arguments_print_usage_and_succeed():
    for args in ([], ["help"], ["--help"]):
        result = aegis(*args)
        assert result.returncode == 0 and result.stdout.startswith("usage: aegis COMMAND")


@pytest.mark.parametrize("args", [["frobnicate"], ["agent", "remove"], ["ladder", "explode"], ["drill"], ["vault"], ["product", "x"], ["setup", "x"]])
def test_an_unknown_command_exits_2_with_usage_on_standard_error(args):
    result = aegis(*args)
    assert result.returncode == 2
    assert "usage: aegis COMMAND" in result.stderr and result.stdout == ""
    assert "unknown command" in result.stderr


# The ladder's own four commands are planned only where the ladder is not installed: see the test
# after this one. A machine running these tests could have it, so they name a path that has none.
NO_LADDER = {"AEGIS_LADDER_BIN": "/nonexistent/aegis-ladder"}

PLANNED = [
    ["up"], ["agent", "install", "web"], ["servers", "add", "web", "10.0.1.10"], ["operators", "add", "you@example.com"],
    ["ladder", "release"], ["ladder", "hold"], ["ladder", "rotate"], ["ladder", "failover"], ["ladder", "window", "20"], ["ladder", "status"],
    ["drill", "block"], ["drill", "read-only"], ["drill", "rotate"], ["drill", "recovery"], ["drill", "quiet-builds"],
    ["vault", "unseal"],
    ["vault", "adopt-role", "myapp"], ["product", "set-login", "myapp"], ["product", "set-service", "myapp.service"],
    ["run-with-db-creds", "--", "true"], ["setup", "sign-in"],
]


@pytest.mark.parametrize("args", PLANNED, ids=lambda a: " ".join(a))
def test_each_planned_command_prints_one_honest_line_and_exits_3(args):
    result = aegis(*args, env=NO_LADDER)
    assert result.returncode == 3
    assert result.stdout == "" and len(result.stderr.strip().splitlines()) == 1
    assert "arrives with the servers" in result.stderr and "nothing was changed" in result.stderr


def test_on_the_data_server_the_ladder_commands_run_the_installed_ladder(tmp_path):
    # Where the installer has put the ladder, release, hold, window and status are that program.
    # Everywhere else (the parametrized test above) they still exit 3.
    said = tmp_path / "said"
    ladder = tmp_path / "aegis-ladder"
    ladder.write_text(f'#!/bin/bash\necho "$*" >> "{said}"\n[ "$1" != window ] || [ "$2" != 999 ] || exit 2\n')
    ladder.chmod(0o755)
    env = {"AEGIS_LADDER_BIN": str(ladder)}
    for args in (["status"], ["release"], ["hold"], ["window", "20"], ["window", "--close"]):
        assert aegis("ladder", *args, env=env).returncode == 0, args
    assert said.read_text().splitlines() == ["status", "release", "hold", "window 20", "window --close"]
    assert aegis("ladder", "window", "999", env=env).returncode == 2          # the ladder's own refusal comes back
    assert aegis("ladder", "window", env=env).returncode == 2                 # bad usage never reaches it
    assert aegis("ladder", "release", "--auto", env=env).returncode == 2      # the timer's word is not a person's
    for rung in ("rotate", "failover"):                                       # rungs 3 and 4 are not built anywhere
        assert aegis("ladder", rung, env=env).returncode == 3
    assert said.read_text().count("\n") == 6


def test_every_planned_command_is_listed_in_help():
    text = aegis("help").stdout
    for words in (["up"], ["agent install"], ["servers add"], ["operators add"], ["ladder"], ["drill"], ["vault adopt-role"],
                  ["vault unseal"], ["quiet-builds"],
                  ["product set-login"], ["product set-service"], ["run-with-db-creds"], ["setup sign-in"]):
        assert words[0] in text


def test_the_command_works_through_a_symbolic_link(tmp_path):
    link = tmp_path / "aegis"
    link.symlink_to(AEGIS)
    result = subprocess.run([str(link), "up"], capture_output=True, text=True)
    assert result.returncode == 3


# ---- render ---------------------------------------------------------------------------------
def render(tmp_path, settings=EXAMPLE, name="out"):
    out = tmp_path / name
    result = aegis("render", "--settings", str(settings), "--out", str(out))
    return result, out


def test_render_writes_the_compose_env_files_and_ladder_conf_from_the_example(tmp_path):
    result, out = render(tmp_path)
    assert result.returncode == 0, result.stderr
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()) == [
        "data.env", "ladder.conf", "puller.conf", "security.env", "wazuh/rolesmapping.json", "web.env"]
    ladder = (out / "ladder.conf").read_text()
    assert "KEEP_OPEN=10.0.1.10:5432" in ladder and "PRIVATE_CIDR=10.0.0.0/16" in ladder and "RELEASE_MINUTES=30" in ladder
    assert "SECURITY_ADMIN_IP=100.64.0.30" in (out / "security.env").read_text()
    assert "DEMO_SERVER_NAME=demo.example.com" in (out / "web.env").read_text()
    assert json.loads((out / "wazuh/rolesmapping.json").read_text())[0]["value"] == ["you@example.com"]


def test_render_is_stable_byte_for_byte_and_writes_nothing_the_second_time(tmp_path):
    first, out_a = render(tmp_path, name="a")
    second, out_b = render(tmp_path, name="b")
    for path in out_a.rglob("*"):
        if path.is_file():
            assert path.read_bytes() == (out_b / path.relative_to(out_a)).read_bytes()
    again = aegis("render", "--settings", str(EXAMPLE), "--out", str(out_a))
    assert again.returncode == 0 and again.stdout == ""


def test_render_output_for_the_example_matches_the_checked_in_expectation(tmp_path):
    _, out = render(tmp_path)
    assert (out / "ladder.conf").read_text() == (
        "# The ladder's settings, read as KEY=VALUE lines and never executed. Rendered by `aegis render`.\n"
        "SERVER=data\nPRIVATE_CIDR=10.0.0.0/16\nADMIN_IF=tailscale0\nKEEP_OPEN=10.0.1.10:5432\nRELEASE_MINUTES=30\n"
        "RUNG2_MODE=automatic\nPRODUCT_LOGIN=svc_app\nRW_GROUP=app_rw\nRO_GROUP=app_ro\nINTAKE_URL=http://10.0.1.30:8480\n"
        "INTAKE_TOKEN_FILE=/run/aegisforge/intake-token\nEVIDENCE_REMOTE=\n")


def test_render_output_contains_no_secret_even_if_one_is_put_in_the_settings(tmp_path):
    planted = tmp_path / "settings.yaml"
    planted.write_text(EXAMPLE.read_text() + "cloud_token: PLANTED-SECRET-VALUE-123\npassword: PLANTED-PASSWORD-456\n")
    result, out = render(tmp_path, planted)
    assert result.returncode == 0
    text = "".join(p.read_text() for p in out.rglob("*") if p.is_file())
    assert "PLANTED" not in text
    assert not re.search(r"(?i)(password|secret|token)=\S{8,}", text)       # no secret-shaped assignment
    assert not re.search(r"=[A-Za-z0-9+/_-]{32,}\s", text.replace("0" * 64, ""))   # no long token-like value


def test_render_holds_a_release_to_the_thirty_minute_ceiling(tmp_path):
    settings = tmp_path / "s.yaml"
    settings.write_text(EXAMPLE.read_text().replace("release_minutes: 30", "release_minutes: 600"))
    _, out = render(tmp_path, settings)
    assert "RELEASE_MINUTES=30\n" in (out / "ladder.conf").read_text()
    settings.write_text(EXAMPLE.read_text().replace("release_minutes: 30", "release_minutes: 10"))
    _, out = render(tmp_path, settings, "ten")
    assert "RELEASE_MINUTES=10\n" in (out / "ladder.conf").read_text()


def test_render_says_what_is_wrong_with_a_bad_address_and_with_a_missing_file(tmp_path):
    settings = tmp_path / "s.yaml"
    settings.write_text(EXAMPLE.read_text().replace("data: 10.0.1.20", "data: not-an-address"))
    result, _ = render(tmp_path, settings)
    assert result.returncode != 0 and "network.data" in result.stderr
    missing = aegis("render", "--settings", str(tmp_path / "nope.yaml"))
    assert missing.returncode == 1 and "not found" in missing.stderr


# ---- setup ----------------------------------------------------------------------------------
def stub(bindir: Path, name: str, body: str):
    path = bindir / name
    path.write_text("#!/bin/bash\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def toolbox(tmp_path):
    """A PATH holding only stand-ins and the few ordinary programs the scripts use."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("bash", "sh", "head", "sed", "mktemp", "install", "dirname", "cat", "rm", "mkdir", "umask", "tr", "env", "uname"):
        found = shutil.which(name)
        if found and not (bindir / name).exists():
            (bindir / name).symlink_to(found)
    return bindir


ANSWERS = "\n".join([
    "example.com", "CLOUD-TOKEN-AAA111", "ADMIN-KEY-BBB222",
    "vault-id", "VAULT-SECRET-CCC333", "wazuh-id", "WAZUH-SECRET-DDD444", "console-id", "CONSOLE-SECRET-EEE555",
    "BETTER-TOKEN-FFF666", "SLACK-HOOK-GGG777", ""])
SECRET_WORDS = ["CLOUD-TOKEN-AAA111", "ADMIN-KEY-BBB222", "VAULT-SECRET-CCC333", "WAZUH-SECRET-DDD444", "CONSOLE-SECRET-EEE555",
                "BETTER-TOKEN-FFF666", "SLACK-HOOK-GGG777"]


def test_setup_keeps_the_answers_only_in_an_encrypted_file_and_never_echoes_a_secret(tmp_path, toolbox):
    captured = tmp_path / "what-sops-was-given.yaml"
    stub(toolbox, "age", "echo age")
    stub(toolbox, "age-keygen", 'if [ "$1" = "-y" ]; then echo age1examplepublickey; else echo "# key" > "$2"; fi')
    # sops stand-in: record the plain text it receives on standard input, and write "ciphertext".
    stub(toolbox, "sops", f'cat > "{captured}"; echo "sops: {{}}"; echo "ENC[AES256_GCM,data:xxxx]"')
    secrets = tmp_path / "home" / "secrets.enc.yaml"
    env = {"PATH": f"{toolbox}", "AEGIS_SECRETS_FILE": str(secrets), "SOPS_AGE_KEY_FILE": str(tmp_path / "home" / "keys.txt"), "HOME": str(tmp_path / "home")}
    result = subprocess.run([AEGIS, "setup"], capture_output=True, text=True, input=ANSWERS, env=env)
    assert result.returncode == 0, result.stderr
    for word in SECRET_WORDS:
        assert word not in result.stdout and word not in result.stderr            # nothing echoed
    assert secrets.exists() and stat.S_IMODE(secrets.stat().st_mode) == 0o600
    on_disk = secrets.read_text()
    assert "ENC[" in on_disk and not any(word in on_disk for word in SECRET_WORDS)   # the file on disk is the encrypted one
    given = captured.read_text()                                                      # sops was handed the answers on a pipe
    assert all(word in given for word in SECRET_WORDS) and "domain: 'example.com'" in given
    assert not (REPO / "secrets.enc.yaml").exists()


def test_setup_without_sops_or_age_says_exactly_what_to_install(tmp_path, toolbox):
    env = {"PATH": f"{toolbox}", "HOME": str(tmp_path)}
    result = subprocess.run([AEGIS, "setup"], capture_output=True, text=True, input=ANSWERS, env=env)
    assert result.returncode == 1
    assert "sops" in result.stderr and "age" in result.stderr and "brew install" in result.stderr
    assert not (tmp_path / ".config" / "aegisforge").exists()


def test_setup_quotes_a_secret_with_an_apostrophe_so_it_stays_one_value(tmp_path, toolbox):
    captured = tmp_path / "given.yaml"
    stub(toolbox, "age", "echo age")
    stub(toolbox, "age-keygen", 'if [ "$1" = "-y" ]; then echo age1x; else echo k > "$2"; fi')
    stub(toolbox, "sops", f'cat > "{captured}"; echo ENC')
    answers = ANSWERS.replace("CLOUD-TOKEN-AAA111", "it's-a-token")
    env = {"PATH": f"{toolbox}", "AEGIS_SECRETS_FILE": str(tmp_path / "s.yaml"), "SOPS_AGE_KEY_FILE": str(tmp_path / "k.txt"), "HOME": str(tmp_path)}
    subprocess.run([AEGIS, "setup"], capture_output=True, text=True, input=answers, env=env, check=True)
    assert "cloud_token: 'it''s-a-token'" in captured.read_text()


# ---- check ----------------------------------------------------------------------------------
def test_check_prints_a_version_for_each_tool_present_and_names_what_is_missing(tmp_path, toolbox):
    for name in ("terraform", "docker", "sops", "age", "vault", "ssh"):
        stub(toolbox, name, f'echo "{name} 9.9.9"')
    result = subprocess.run([AEGIS, "check"], capture_output=True, text=True, env={"PATH": str(toolbox)})
    assert result.returncode == 1                                            # cosign is not there
    assert "ok       terraform  terraform 9.9.9" in result.stdout
    assert re.search(r"MISSING  cosign\s+install: ", result.stdout)
    stub(toolbox, "cosign", 'echo "GitVersion:    v2.5.3"')
    result = subprocess.run([AEGIS, "check"], capture_output=True, text=True, env={"PATH": str(toolbox)})
    assert result.returncode == 0 and "ok       cosign     v2.5.3" in result.stdout
