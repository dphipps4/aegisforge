"""The installers are quiet and idempotent, and the puller refuses what is not signed.

Each installer builds ONE script and sends it to a server in ONE ssh session. Here the script is run
for real against a scratch folder (AEGIS_ROOT) with stand-ins for systemctl, dpkg, apt and the other
programs a server has, and the stand-ins write down what they were asked to do.
"""
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL = REPO / "deploy" / "install"

needs_jq = pytest.mark.skipif(shutil.which("jq") is None, reason="the puller needs jq, as a server has")

STUBS = {
    # name: body. $STUB_LOG collects every call; $STUB_STATE remembers what was enabled or started.
    "systemctl": r'''
echo "systemctl $*" >> "$STUB_LOG"
case "$1" in
  restart) [ -e "$AEGIS_ROOT/run/aegisforge-deploying" ] && echo "marker-present-at-restart" >> "$STUB_LOG" ;;
  enable) touch "$STUB_STATE/enabled-$2" ;;
  start) touch "$STUB_STATE/started-$2" ;;
  is-enabled) [ -e "$STUB_STATE/enabled-${@: -1}" ] || exit 1 ;;
  is-active) [ -e "$STUB_STATE/started-${@: -1}" ] || exit 1 ;;
esac
exit 0
''',
    "dpkg": "exit 0",             # every package is already installed
    "apt-get": 'echo "apt-get $*" >> "$STUB_LOG"',
    "apt-mark": "exit 0",
    "curl": 'echo "curl $*" >> "$STUB_LOG"; exit 22',
    "logger": 'echo "logger $*" >> "$STUB_LOG"',
    "docker": 'echo "docker $*" >> "$STUB_LOG"; exit 0',
    "flock": "exit 0",
    "ip": "exit 0",
    "sleep": "exit 0",
}


@pytest.fixture
def server(tmp_path, monkeypatch):
    """A scratch 'server': a root folder, stand-in programs on PATH, and a log of what they were asked."""
    root, bindir, state = tmp_path / "root", tmp_path / "bin", tmp_path / "state"
    for folder in (root, bindir, state):
        folder.mkdir()
    for name, body in STUBS.items():
        path = bindir / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "calls.log"
    log.write_text("")
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setenv("AEGIS_ROOT", str(root))
    monkeypatch.setenv("STUB_LOG", str(log))
    monkeypatch.setenv("STUB_STATE", str(state))
    monkeypatch.setenv("AEGIS_ENROLL_WAIT", "0")
    # The bouncer package leaves this file behind; a stand-in package manager does not.
    conf = root / "etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
    conf.parent.mkdir(parents=True)
    conf.write_text("api_url: http://127.0.0.1:8080/\napi_key: ${API_KEY}\nupdate_frequency: 10s\n")
    return type("Server", (), {"root": root, "log": log, "bin": bindir, "tmp": tmp_path})


def run_script(script: str, check=True):
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=check, env=os.environ)


def dry_run(installer: str, role: str, env=None) -> str:
    """The script an installer would send to the server."""
    full = {**os.environ, "AEGIS_DRY_RUN": "1", **(env or {})}
    result = subprocess.run([str(INSTALL / installer), role], capture_output=True, text=True, env=full, check=True)
    return result.stdout


def fake_repo(server, with_ladder=True) -> dict:
    repo = server.tmp / "repo"
    (repo / "ladder").mkdir(parents=True)
    if with_ladder:
        (repo / "ladder" / "aegis-ladder").write_text("#!/bin/bash\necho ladder\n")
    rendered = server.tmp / "rendered"
    rendered.mkdir()
    (rendered / "ladder.conf").write_text("SERVER=data\nPRIVATE_CIDR=10.0.0.0/16\n")
    return {"AEGIS_REPO_DIR": str(repo), "AEGIS_RENDERED": str(rendered)}


def snapshot(root: Path) -> dict:
    return {str(p.relative_to(root)): (p.stat().st_mtime_ns, p.read_bytes()) for p in sorted(root.rglob("*")) if p.is_file()}


def written(out: str) -> list[str]:
    """The lines an installer prints when it writes or creates something."""
    return [line for line in out.splitlines() if line.startswith(("changed:", "created:"))]


def calls(server) -> list[str]:
    return server.log.read_text().splitlines()


AGENT_ENV = {"AEGIS_WAZUH_ENROLL_PASS": "enroll-pass-1", "AEGIS_BOUNCER_KEY": "bouncer-key-1", "SECURITY_PRIVATE_IP": "10.0.1.30"}


@pytest.mark.parametrize("role", ["web", "data", "security"])
def test_the_agent_installer_changes_files_the_first_time_and_nothing_the_second(server, role):
    env = {**AGENT_ENV, **(fake_repo(server) if role == "data" else {})}
    script = dry_run("agent.sh", role, env)

    first = run_script(script)
    assert "changed: /var/ossec/etc/ossec.conf" in first.stdout
    after_first = snapshot(server.root)
    server.log.write_text("")

    second = run_script(script)
    assert not written(second.stdout)
    assert f"unchanged: the {role} server already matches" in second.stdout
    assert snapshot(server.root) == after_first            # no file rewritten: same bytes, same modification time
    assert not [c for c in calls(server) if c.startswith("systemctl restart")]   # nothing restarted


def test_the_marker_is_there_while_a_service_restarts_and_gone_at_the_end(server):
    script = dry_run("agent.sh", "web", AGENT_ENV)
    run_script(script)
    assert "marker-present-at-restart" in calls(server)
    assert not (server.root / "run" / "aegisforge-deploying").exists()


def test_file_integrity_watches_the_three_folders_and_data_also_its_secrets(server):
    run_script(dry_run("agent.sh", "web", AGENT_ENV))
    web = (server.root / "var/ossec/etc/ossec.conf").read_text()
    for folder in ("/etc/aegisforge", "/root/.ssh", "/etc/systemd/system"):
        assert f'<directories realtime="yes">{folder}</directories>' in web
    assert "/etc/aegisforge/secrets" not in web

    run_script(dry_run("agent.sh", "data", {**AGENT_ENV, **fake_repo(server)}))
    data = (server.root / "var/ossec/etc/ossec.conf").read_text()
    assert '<directories realtime="yes">/etc/aegisforge/secrets</directories>' in data
    assert "<address>10.0.1.30</address>" in data


def test_the_enrollment_password_is_written_for_enrollment_and_removed_once_the_agent_has_a_key(server):
    script = dry_run("agent.sh", "web", AGENT_ENV)
    run_script(script)
    assert (server.root / "var/ossec/etc/authd.pass").read_text() == "enroll-pass-1"
    keys = server.root / "var/ossec/etc/client.keys"
    keys.write_text("001 web any key\n")
    run_script(script)
    assert not (server.root / "var/ossec/etc/authd.pass").exists()       # it does not stay on the disk


def test_data_gets_the_ladder_and_the_wazuh_response_that_runs_it(server):
    run_script(dry_run("agent.sh", "data", {**AGENT_ENV, **fake_repo(server)}))
    ladder = server.root / "usr/local/sbin/aegis-ladder"
    assert ladder.read_text().startswith("#!/bin/bash") and os.access(ladder, os.X_OK)
    wrapper = (server.root / "var/ossec/active-response/bin/aegis-ladder-ar").read_text()
    assert "/usr/local/sbin/aegis-ladder trip" in wrapper
    assert (server.root / "etc/aegisforge/ladder.conf").read_text().startswith("SERVER=data")


def test_web_gets_the_web_bans_unit_bound_to_the_bouncer_and_the_other_roles_do_not(server):
    run_script(dry_run("agent.sh", "web", AGENT_ENV))
    unit = (server.root / "etc/systemd/system/aegisforge-web-bans.service").read_text()
    assert "PartOf=crowdsec-firewall-bouncer.service" in unit and "After=crowdsec-firewall-bouncer.service" in unit
    script = (server.root / "usr/local/sbin/aegis-web-bans").read_text()
    assert "--ctstate NEW" in script and 'PORTS="80,443"' in script
    run_script(dry_run("agent.sh", "security", AGENT_ENV))
    assert not [p for p in (server.root / "etc/systemd/system").glob("*web-bans*")][1:]   # only web's own copy exists


def test_the_bouncer_is_keyed_to_the_engine_and_only_rewritten_when_the_key_changes(server):
    run_script(dry_run("agent.sh", "web", AGENT_ENV))
    conf = server.root / "etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
    assert "api_url: http://10.0.1.30:8080/" in conf.read_text() and "api_key: bouncer-key-1" in conf.read_text()
    assert "update_frequency: 10s" in conf.read_text()          # the rest of the file is kept
    before = conf.stat().st_mtime_ns
    run_script(dry_run("agent.sh", "web", AGENT_ENV))
    assert conf.stat().st_mtime_ns == before


def test_an_installer_sends_one_ssh_session_with_the_whole_script_on_standard_input(server, tmp_path):
    ssh = server.bin / "ssh"
    ssh.write_text('#!/bin/bash\necho "ssh $*" >> "$STUB_LOG"\nexec bash -s\n')
    ssh.chmod(0o755)
    env = {**os.environ, **AGENT_ENV}
    subprocess.run([str(INSTALL / "agent.sh"), "web"], env=env, check=True, capture_output=True, text=True)
    ssh_calls = [c for c in calls(server) if c.startswith("ssh ")]
    assert len(ssh_calls) == 1 and ssh_calls[0].endswith("root@aegis-web bash -s")


def test_no_secret_is_ever_on_a_command_line_of_the_dry_run_script(server):
    script = dry_run("agent.sh", "web", {**AGENT_ENV, "AEGIS_WAZUH_ENROLL_PASS": "super secret & value"})
    # The value travels as a quoted assignment inside the script, not as an argument to anything.
    assert "ENROLL_PASS=super\\ secret\\ \\&\\ value" in script


def test_the_host_firewall_is_installed_quietly_and_never_touches_80_or_443(server):
    script = dry_run("host_firewall.sh", "web")
    first = run_script(script)
    assert "changed: /usr/local/sbin/aegis-firewall" in first.stdout
    body = (server.root / "usr/local/sbin/aegis-firewall").read_text()
    ports = next(line for line in body.splitlines() if line.startswith("PORTS=")).split('"')[1].split(",")
    assert {"5432", "8200"} <= set(ports) and not {"80", "443", "22"} & set(ports)
    assert "DOCKER-USER" in body
    after = snapshot(server.root)
    second = run_script(script)
    assert not written(second.stdout) and snapshot(server.root) == after


def test_the_puller_installer_needs_the_owner_and_name_and_writes_them_to_its_settings(server):
    refused = subprocess.run([str(INSTALL / "install_puller.sh"), "web"], capture_output=True, text=True,
                             env={**os.environ, "AEGIS_DRY_RUN": "1", "AEGIS_REPO_OWNER": "", "AEGIS_REPO_NAME": ""})
    assert refused.returncode == 2 and "AEGIS_REPO_OWNER" in refused.stderr
    script = dry_run("install_puller.sh", "web", {"AEGIS_REPO_OWNER": "octo", "AEGIS_REPO_NAME": "aegis-test"})
    # cosign is "installed" already as far as the script can tell: a stand-in that reports the pinned version.
    cosign = server.bin / "cosign"
    cosign.write_text('#!/bin/bash\necho "GitVersion:    v2.5.3"\n')
    cosign.chmod(0o755)
    run_script(script)
    assert (server.root / "etc/aegisforge/puller.conf").read_text() == "REPO_OWNER=octo\nREPO_NAME=aegis-test\nROLE=web\n"
    assert os.access(server.root / "usr/local/sbin/aegis-puller", os.X_OK)
    assert "OnUnitActiveSec=1min" in (server.root / "etc/systemd/system/aegisforge-puller.timer").read_text()
    after = snapshot(server.root)
    second = run_script(script)
    assert not written(second.stdout) and snapshot(server.root) == after


# ---------------------------------------------------------------------------------------------
# The puller itself
# ---------------------------------------------------------------------------------------------
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
REF_OLD = f"ghcr.io/octo/aegis-test/demo@sha256:{DIGEST_A}"
REF_NEW = f"ghcr.io/octo/aegis-test/demo@sha256:{DIGEST_B}"


@pytest.fixture
def puller(server, monkeypatch):
    root = server.root
    (root / "etc/aegisforge").mkdir(parents=True, exist_ok=True)
    (root / "etc/aegisforge/puller.conf").write_text("REPO_OWNER=octo\nREPO_NAME=aegis-test\nROLE=web\n")
    (root / "etc/aegisforge/images.env").write_text(f"AEGIS_IMAGE_DEMO={REF_OLD}\n")
    releases = server.tmp / "releases"
    releases.mkdir()
    # curl: copy the asset named by the end of the address, or fail like an absent file.
    (server.bin / "curl").write_text('#!/bin/bash\nout=""; url=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift;; http*) url=$1;; esac; shift; done\n'
                                     'echo "curl $url" >> "$STUB_LOG"\nf="$RELEASES/$(basename "$url")"\n[ -f "$f" ] || exit 22\ncp "$f" "$out"\n')
    # cosign: `verify` succeeds only for references listed in $COSIGN_GOOD; verify-blob unless $BLOB_BAD.
    (server.bin / "cosign").write_text('#!/bin/bash\necho "cosign $*" >> "$STUB_LOG"\n'
                                       'if [ "$1" = verify-blob ]; then [ -z "${BLOB_BAD:-}" ]; exit; fi\n'
                                       'ref="${@: -1}"; grep -qxF "$ref" "$COSIGN_GOOD" 2>/dev/null || { echo "no matching signatures" >&2; exit 1; }\n')
    for name in ("curl", "cosign"):
        (server.bin / name).chmod(0o755)
    good = server.tmp / "good"
    good.write_text("")
    monkeypatch.setenv("RELEASES", str(releases))
    monkeypatch.setenv("COSIGN_GOOD", str(good))
    state = {"releases": releases, "good": good}

    def publish(images: dict, bundle=True):
        (releases / "aegisforge-release.json").write_text(json.dumps({"version": "v9.9.9", "images": images}))
        if bundle:
            (releases / "aegisforge-release.json.sigstore.json").write_text("{}")
        elif (releases / "aegisforge-release.json.sigstore.json").exists():
            (releases / "aegisforge-release.json.sigstore.json").unlink()

    def run():
        return subprocess.run(["bash", str(INSTALL / "puller.sh")], capture_output=True, text=True, env=os.environ)

    state.update(publish=publish, run=run, images=root / "etc/aegisforge/images.env")
    return type("Puller", (), state)


def compose_calls(server):
    return [c for c in calls(server) if c.startswith("docker compose")]


@needs_jq
def test_a_signed_image_is_verified_and_then_started_by_digest(server, puller):
    puller.publish({"demo": REF_NEW})
    puller.good.write_text(REF_NEW + "\n")
    result = puller.run()
    assert "started demo" in result.stderr
    assert puller.images.read_text().strip() == f"AEGIS_IMAGE_DEMO={REF_NEW}"
    (up,) = compose_calls(server)
    assert up.endswith("up -d --no-build demo") and "web.yml" in up
    verify = next(c for c in calls(server) if c.startswith("cosign verify ") and REF_NEW in c)
    assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in verify


@needs_jq
def test_verification_is_bound_to_this_repositorys_release_workflow(server, puller):
    puller.publish({"demo": REF_NEW})
    puller.good.write_text(REF_NEW + "\n")
    puller.run()
    verify = next(c for c in calls(server) if c.startswith("cosign verify ") and REF_NEW in c)
    assert r"--certificate-identity-regexp ^https://github\.com/octo/aegis-test/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9].*)$" in verify
    blob = next(c for c in calls(server) if c.startswith("cosign verify-blob"))
    assert "octo/aegis-test" in blob


@needs_jq
def test_an_unsigned_image_is_refused_logged_and_the_old_one_keeps_running(server, puller):
    puller.publish({"demo": REF_NEW})           # nothing is in the good list: its signature does not verify
    result = puller.run()
    assert "REFUSED" in result.stderr and REF_NEW in result.stderr
    assert puller.images.read_text().strip() == f"AEGIS_IMAGE_DEMO={REF_OLD}"     # unchanged
    assert compose_calls(server) == []                                              # nothing was started
    assert any(c.startswith("logger -t aegis-puller -p auth.err") for c in calls(server))   # and it is logged where Wazuh reads


@needs_jq
def test_a_refusal_is_reported_once_and_not_every_minute(server, puller):
    puller.publish({"demo": REF_NEW})
    first, second = puller.run(), puller.run()
    assert "REFUSED" in first.stderr and "REFUSED" not in second.stderr


@needs_jq
def test_an_image_named_by_tag_is_refused_without_asking_cosign(server, puller):
    puller.publish({"demo": "ghcr.io/octo/aegis-test/demo:v9.9.9"})
    result = puller.run()
    assert "not an image named by digest" in result.stderr
    assert not [c for c in calls(server) if c.startswith("cosign verify ")]
    assert puller.images.read_text().strip() == f"AEGIS_IMAGE_DEMO={REF_OLD}"


@needs_jq
def test_a_release_with_no_signature_bundle_changes_nothing(server, puller):
    puller.publish({"demo": REF_NEW}, bundle=False)
    puller.good.write_text(REF_NEW + "\n")
    result = puller.run()
    assert "no signature bundle" in result.stderr
    assert puller.images.read_text().strip() == f"AEGIS_IMAGE_DEMO={REF_OLD}" and compose_calls(server) == []


@needs_jq
def test_a_release_file_with_a_bad_signature_changes_nothing(server, puller, monkeypatch):
    monkeypatch.setenv("BLOB_BAD", "1")
    puller.publish({"demo": REF_NEW})
    puller.good.write_text(REF_NEW + "\n")
    result = puller.run()
    assert "release file's signature" in result.stderr
    assert puller.images.read_text().strip() == f"AEGIS_IMAGE_DEMO={REF_OLD}" and compose_calls(server) == []


@needs_jq
def test_nothing_new_means_no_verification_no_start_and_no_noise(server, puller):
    puller.publish({"demo": REF_OLD})                       # already what runs
    result = puller.run()
    assert result.stderr == "" and compose_calls(server) == []
    assert not [c for c in calls(server) if c.startswith("cosign verify ")]


@needs_jq
def test_a_service_that_belongs_to_another_server_is_ignored(server, puller):
    puller.publish({"demo": REF_OLD, "postgres": f"ghcr.io/octo/aegis-test/postgres@sha256:{DIGEST_B}"})
    puller.run()
    assert compose_calls(server) == [] and "POSTGRES" not in puller.images.read_text()


@needs_jq
def test_the_marker_is_cleared_after_a_start(server, puller):
    puller.publish({"demo": REF_NEW})
    puller.good.write_text(REF_NEW + "\n")
    puller.run()
    assert not (server.root / "run" / "aegisforge-deploying").exists()


def test_a_bad_owner_in_the_settings_makes_the_puller_do_nothing(server, puller):
    (server.root / "etc/aegisforge/puller.conf").write_text("REPO_OWNER=bad owner;rm\nREPO_NAME=x\nROLE=web\n")
    puller.publish({"demo": REF_NEW})
    result = puller.run()
    assert result.returncode == 0 and "REPO_OWNER" in result.stderr and compose_calls(server) == []


def test_the_release_workflow_signs_by_digest_and_asks_for_the_identity_the_puller_checks():
    workflow = (REPO / "deploy" / "release.workflow.example.yml").read_text()
    assert "id-token: write" in workflow and 'cosign sign --yes "$ref@$digest"' in workflow
    assert "cosign sign-blob" in workflow and "aegisforge-release.json.sigstore.json" in workflow
    puller = (INSTALL / "puller.sh").read_text()
    assert 'RELEASE_WORKFLOW=".github/workflows/release.yml"' in puller
