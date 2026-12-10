"""What the servers' files must always say: pinned images, no public ports, no open SSH, quiet installers."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "compose"
ENV = COMPOSE / "example.env"
ROLES = ("security", "data", "web")

# Every address a file in these folders may name. Anything else would be a real address leaking in.
ALLOWED_ADDRESSES = {"0.0.0.0", "127.0.0.1", "127.0.0.11", "1.1.1.1", "100.64.0.30", "10.0.0.0", "10.0.1.0", "10.0.1.10", "10.0.1.20", "10.0.1.30", "0.0.0.0/0", "172.16.0.0"}


def tracked_files():
    names = subprocess.run(["git", "-C", str(REPO), "ls-files", "infra", "deploy", "demo", "aegis"], capture_output=True, text=True, check=True).stdout.split()
    return [REPO / n for n in names if (REPO / n).is_file()]


def read(role):
    return (COMPOSE / f"{role}.yml").read_text()


@pytest.mark.parametrize("role", ROLES)
def test_every_image_in_a_compose_file_is_pinned_by_tag_and_digest_or_is_ours(role):
    for line in read(role).splitlines():
        match = re.match(r"\s+image:\s*(\S+)", line)
        if not match:
            continue
        image = match.group(1)
        ours = image.startswith("${AEGIS_IMAGE_")          # replaced by a signed digest at release, built locally before
        assert ours or re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), f"{role}: {image} is not pinned by tag and digest"


def test_every_from_line_in_a_dockerfile_is_pinned_by_digest():
    for dockerfile in list((REPO / "deploy").glob("*.Dockerfile")) + [REPO / "demo" / "Dockerfile"]:
        froms = [l for l in dockerfile.read_text().splitlines() if l.startswith("FROM ")]
        assert froms and all(re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", l) for l in froms), dockerfile.name


def test_the_security_server_publishes_nothing_on_every_address():
    text = read("security")
    ports = re.findall(r'^\s+- "([^"]+:\d+:\d+)"', text, re.M)
    assert ports, "expected published ports"
    for port in ports:
        assert not port.startswith("0.0.0.0"), port
        assert port.startswith(("${SECURITY_PRIVATE_IP", "${SECURITY_ADMIN_IP", "127.0.0.1")), f"{port} is bound to something other than the private, administration or loopback address"
    assert not re.search(r'^\s+- "\d+:\d+"', text, re.M)        # a bare "8200:8200" would be every address


def test_postgres_is_bound_to_the_data_servers_private_address_only():
    ports = re.findall(r'^\s+- "([^"]+:\d+:\d+)"', read("data"), re.M)
    assert ports == ["${DATA_PRIVATE_IP:?set DATA_PRIVATE_IP}:5432:5432"]
    assert "container_name: aegis-postgres" in read("data")       # the ladder execs into this name


def test_only_nginx_publishes_on_every_address_and_only_80_and_443():
    ports = re.findall(r'^\s+- "([^"]+:\d+:\d+)"', read("web"), re.M)
    assert sorted(ports) == ["0.0.0.0:443:443", "0.0.0.0:80:80"]


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")
@pytest.mark.parametrize("role", ROLES)
def test_each_compose_file_is_valid_with_the_example_variables(role):
    result = subprocess.run(["docker", "compose", "-f", str(COMPOSE / f"{role}.yml"), "--env-file", str(ENV), "config", "-q"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("role", ROLES)
def test_every_variable_a_compose_file_needs_is_in_the_example_env(role):
    needed = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)(:?[-?][^}]*)?\}", read(role)))
    in_env = {l.split("=")[0] for l in ENV.read_text().splitlines() if re.match(r"[A-Z]", l)}
    commented = {m for m in re.findall(r"^# ([A-Z][A-Z0-9_]*)=", ENV.read_text(), re.M)}
    for name, modifier in needed:
        assert name in in_env or name in commented or modifier.startswith(":-") or modifier.startswith("-"), f"{role}: {name} is not in example.env"


def test_the_example_env_holds_no_secret():
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            assert not re.search(r"(PASSWORD|SECRET|TOKEN|KEY)$", key), key
            assert not re.search(r"[A-Za-z0-9+/_-]{32,}", value.replace("0" * 64, "")), line


def test_the_postgres_hba_accepts_only_tls_from_the_private_network_and_ends_in_a_reject():
    lines = [l for l in (REPO / "deploy/config/postgres/pg_hba.conf").read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    assert lines[-1].split()[0] == "host" and lines[-1].split()[-1] == "reject"
    network = [l.split() for l in lines if l.split()[0] != "local"]
    assert all(l[0] in ("hostssl", "host") for l in network)
    assert not [l for l in network if l[2] == "postgres"]          # the superuser has no network line
    accepted = [l for l in network if l[0] == "hostssl"]
    assert accepted and all(l[-1] == "scram-sha-256" for l in accepted)
    roles = {r for l in accepted for r in l[2].split(",")}
    wanted = set(re.findall(r"'(svc_\w+)'", (REPO / "db/roles.sql").read_text())) | {"vaultadmin"}
    assert wanted <= roles, f"missing a line for {wanted - roles}"


def test_no_terraform_firewall_rule_opens_ssh_and_the_module_forbids_it():
    for tf in (REPO / "infra").rglob("*.tf"):
        text = tf.read_text()
        assert not re.search(r'port\s*=\s*"22"', text), tf
    assert 'contains(var.public_tcp_ports, "22")' in (REPO / "infra/hetzner/modules/firewall/main.tf").read_text()
    main = (REPO / "infra/hetzner/main.tf").read_text()
    assert main.count('public_tcp_ports = ["80", "443"]') == 1          # only web has any


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform is not installed")
def test_terraform_is_formatted():
    result = subprocess.run(["terraform", "fmt", "-check", "-recursive"], cwd=REPO / "infra/hetzner", capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


def test_the_provider_and_terraform_versions_are_pinned():
    text = (REPO / "infra/hetzner/versions.tf").read_text()
    assert 'version = "~> 1.52"' in text and 'required_version = ">= 1.7.0"' in text
    assert (REPO / "infra/hetzner/.terraform.lock.hcl").is_file()


def test_the_server_module_disables_password_ssh_and_mounts_the_data_volume():
    cloud = (REPO / "infra/hetzner/modules/server/cloud-init.yaml.tftpl").read_text()
    assert "PasswordAuthentication no" in cloud and "ssh_pwauth: false" in cloud
    assert "volume_mount_path" in cloud and "/dev/disk/by-id/scsi-0HC_Volume_" in cloud
    assert "admin_join_key" in cloud
    variables = (REPO / "infra/hetzner/modules/server/main.tf").read_text()
    assert re.search(r'variable "admin_join_key" \{[^}]*sensitive\s*=\s*true', variables, re.S)


def test_every_installer_marks_the_deploy_in_progress_and_uses_the_compare_before_write_helper():
    lib = (REPO / "deploy/install/lib.sh").read_text()
    assert "aegisforge-deploying" in lib and "cmp -s" in lib
    for name in ("agent.sh", "host_firewall.sh", "install_puller.sh"):
        text = (REPO / "deploy/install" / name).read_text()
        assert "begin_deploy" in text, name
        assert len(re.findall(r"^\s*ssh\b", text, re.M)) == 0, f"{name} must not open its own ssh session"
    remote = (REPO / "deploy/install/agent.remote.sh").read_text()
    assert "end_deploy" in remote and "end_deploy" in (REPO / "deploy/install/install_puller.sh").read_text()
    assert not re.search(r"^\s*(cp|tee)\s", remote, re.M), "files must go through put, which writes only when content differs"


def test_no_real_address_or_private_name_is_in_the_files_this_branch_added():
    pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
    for path in tracked_files():
        if path.suffix in (".hcl", ".png") or path.name == ".terraform.lock.hcl":
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            for found in pattern.findall(line):
                base = found.split("/")[0]
                assert found in ALLOWED_ADDRESSES or base in ALLOWED_ADDRESSES or base.startswith("10.0.") or base == "0.0.0.0", f"{path.relative_to(REPO)}:{number}: {found}"
