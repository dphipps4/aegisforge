"""The release workflow, as far as it can be held without a registry.

It is in place, and until the first tag is pushed it has never run. What can
be wrong with it without running it is checked here, each in a way that fails when the file drifts.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
PATH = REPO / ".github" / "workflows" / "release.yml"
TEXT = PATH.read_text()
WORKFLOW = yaml.safe_load(TEXT)
STEPS = WORKFLOW["jobs"]["release"]["steps"]
SCRIPT = "\n".join(step.get("run", "") for step in STEPS)
BUILDS = re.findall(r"^\s*build_one (\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$", SCRIPT, re.M)


def test_every_action_is_pinned_to_a_full_commit_with_its_version_beside_it():
    uses = re.findall(r"^\s*- uses: (\S+)(.*)$", TEXT, re.M)
    assert len(uses) == 5
    for action, rest in uses:
        assert re.fullmatch(r"[\w-]+/[\w-]+@[0-9a-f]{40}", action), f"{action} is not pinned to a commit"
        assert re.search(r"#\s*v\d+\.\d+\.\d+", rest), f"{action} does not say which version that commit was"


def test_it_runs_only_on_a_version_tag_with_three_permissions_and_no_secret_of_ours():
    assert WORKFLOW[True] == {"push": {"tags": ["v[0-9]*"]}}          # YAML reads the key `on` as true
    assert WORKFLOW["permissions"] == {"contents": "write", "packages": "write", "id-token": "write"}
    assert set(re.findall(r"secrets\.(\w+)", TEXT)) == {"GITHUB_TOKEN"}
    assert "ssh" not in SCRIPT and "curl" not in SCRIPT, "the build connects to no server"


def test_every_image_the_compose_files_name_is_built_from_a_file_that_exists():
    wanted = set()
    for name in ("aegisforge.yml", "aegisforge.server.yml"):
        wanted |= set(re.findall(r"ghcr\.io/dphipps4/aegisforge/([a-z-]+):", (REPO / "deploy" / "compose" / name).read_text()))
    built = {name for name, _context, _file, _platforms in BUILDS}
    assert wanted and wanted <= built, f"named in a compose file and never built: {sorted(wanted - built)}"
    assert built - wanted == {"demo"}
    for name, context, dockerfile, _platforms in BUILDS:
        assert (REPO / dockerfile).is_file(), f"{name}: {dockerfile} does not exist"
        assert (REPO / context).is_dir(), f"{name}: the build context {context} does not exist"


def test_the_build_contexts_are_the_ones_the_build_files_use():
    wanted = {}
    for name in ("aegisforge.build.yml", "aegisforge.server.build.yml"):
        for service, body in yaml.safe_load((REPO / "deploy" / "compose" / name).read_text())["services"].items():
            build = body["build"]
            context = (REPO / "deploy" / "compose" / build["context"]).resolve()
            wanted[service] = (context, (context / build.get("dockerfile", "Dockerfile")).resolve())
    by_name = {name: ((REPO / context).resolve(), (REPO / dockerfile).resolve()) for name, context, dockerfile, _p in BUILDS}
    same = {"rules-init": "tune", "rules-puller": "tune", "crowdsec-agent": "crowdsec", "wazuh-certs-init": "wazuh-manager"}
    for service, pair in wanted.items():
        assert by_name[same.get(service, service)] == pair, service


def test_what_a_consumer_includes_is_built_for_both_processor_kinds():
    laptop = set(re.findall(r"ghcr\.io/dphipps4/aegisforge/([a-z-]+):", (REPO / "deploy" / "compose" / "aegisforge.yml").read_text()))
    for name, _context, _file, platforms in BUILDS:
        if name in laptop:
            assert platforms == '"$both"', f"{name} is in the file a consumer includes and is not built for both"
    assert "both=linux/amd64,linux/arm64" in SCRIPT


def test_images_and_the_compose_application_are_signed_by_digest_and_the_version_has_no_v():
    assert 'cosign sign --yes "$ref@$digest"' in SCRIPT and 'cosign sign --yes "$IMAGE_BASE/compose@$digest"' in SCRIPT
    assert not re.search(r"cosign sign --yes \S*:\$", SCRIPT), "never signed by tag"
    assert 'echo "version=${GITHUB_REF_NAME#v}"' in SCRIPT and '--tag "$ref:$VERSION"' in SCRIPT
    # "edge" is the name the compose files fall back to and the pages' commands use, so a release
    # moves it to the same bytes it has just built: one build, two tags, signed once by digest.
    assert '--tag "$ref:$VERSION" --tag "$ref:edge" --file' in SCRIPT
    assert 'export AEGIS_VERSION="$VERSION"' in SCRIPT
    assert 'publish -y --resolve-image-digests "$IMAGE_BASE/compose:$VERSION"' in SCRIPT
    assert "cosign sign-blob --yes --bundle aegisforge-release.json.sigstore.json aegisforge-release.json" in SCRIPT


def test_a_release_the_pullers_would_refuse_stops_before_it_is_announced():
    names = [step.get("name", "") for step in STEPS]
    assert names.index("Check one signature the way a puller will") < names.index("Publish the release")
    puller = (REPO / "deploy" / "install" / "puller.sh").read_text()
    assert 'RELEASE_WORKFLOW=".github/workflows/release.yml"' in puller and 'ISSUER="https://token.actions.githubusercontent.com"' in puller
    check = next(step["run"] for step in STEPS if step.get("name") == "Check one signature the way a puller will")
    assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in check
    assert "/\\\\.github/workflows/release\\\\.yml@refs/(heads/master|tags/v[0-9].*)" in check
    assert "refs/(heads/master|tags/v[0-9].*)" in puller


def test_a_release_candidate_is_marked_a_pre_release():
    publish = next(step["run"] for step in STEPS if step.get("name") == "Publish the release")
    assert '[[ "${GITHUB_REF_NAME}" == *-* ]] && flags+=(--prerelease)' in publish


def test_every_shell_step_stops_at_its_first_error():
    for step in STEPS:
        if "\n" in step.get("run", ""):
            assert step["run"].lstrip().startswith("set -euo pipefail"), step.get("name")


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")
def test_the_compose_application_publishes_in_a_dry_run_with_the_flags_the_workflow_uses():
    help_text = subprocess.run(["docker", "compose", "publish", "--help"], capture_output=True, text=True).stdout
    assert "--resolve-image-digests" in help_text and "--yes" in help_text
    done = subprocess.run(["docker", "compose", "--dry-run", "-f", str(REPO / "deploy/compose/aegisforge.yml"), "publish", "-y",
                           "registry.invalid/aegisforge/compose:0.0.0-test"], capture_output=True, text=True,
                          env={"PATH": subprocess.os.environ["PATH"], "HOME": subprocess.os.environ.get("HOME", "/"),
                               "AEGIS_VERSION": "0.0.0-test"})
    assert done.returncode == 0, (done.stdout + done.stderr)[-600:]


def test_the_maintainers_page_says_what_he_does_and_how_far_the_workflow_has_run():
    page = (REPO / "docs" / "releasing.md").read_text()
    assert "`.github/workflows/release.yml`" in page
    assert "git tag v1.0.0-rc.1" in page and "This workflow has never run." not in page
    assert "release candidates only" in page and "No final version has been tagged." in page
    for name, *_ in BUILDS:
        assert f"`{name}`" in page, f"{name} is built and not in the list of packages to make public"
    # Its path is its identity to the pullers, so it is in exactly one place.
    assert PATH.is_file() and not (REPO / "deploy" / "release.workflow.example.yml").exists()
