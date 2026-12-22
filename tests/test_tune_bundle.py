"""Rules between hosts: a manifest signed on the core host, pulled and checked by every other host."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tune import bundle, install  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH's ssh-keygen")
FILES = {"falco/aegis_overrides.yaml": "- macro: ours\n  condition: (proc.name = cat)\n",
         "wazuh/local_rules.xml": "<group name='aegis'/>\n",
         "crowdsec/parsers/s02-enrich/aegis-health.yaml": "name: aegis/health\n"}


def keypair(folder: Path, name="key"):
    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "rules", "-f", str(folder / name)], check=True)
    return folder / name, (folder / f"{name}.pub").read_text()


@pytest.fixture
def core(tmp_path):
    """A core host that has installed FILES and published their signed manifest."""
    key, public = keypair(tmp_path / "secrets")
    key.chmod(0o644)          # a mounted secret is often readable by others; signing must still work
    target = tmp_path / "core-rules"
    version = bundle.publish(target, FILES, key)
    install.LocalDirectory(target).install(FILES)
    bundle.commit(target)
    return {"target": target, "public": public, "version": version, "key": key}


def serving(folder: Path, change=None):
    """What intake does: the manifest, its signature, and each listed file, from the core's rule folder."""
    def fetch(path: str) -> bytes:
        name = {"/v1/rules/manifest": bundle.MANIFEST, "/v1/rules/manifest.sig": bundle.SIGNATURE}.get(path) or path.removeprefix("/v1/rules/files/")
        data = (folder / name).read_bytes()
        return change(path, data) if change else data
    return fetch


def test_a_host_pulls_exactly_what_the_core_host_published(core, tmp_path):
    host = tmp_path / "host-rules"
    result = bundle.pull(serving(core["target"]), core["public"], host)
    assert sorted(result["changed"]) == sorted(FILES) and result["version"] == core["version"]
    assert {p: (host / p).read_text() for p in FILES} == FILES
    again = bundle.pull(serving(core["target"]), core["public"], host)
    assert again["changed"] == [] and again["removed"] == []


def test_a_lesson_switched_off_on_the_core_host_leaves_the_other_host_too(core, tmp_path):
    host = tmp_path / "host-rules"
    bundle.pull(serving(core["target"]), core["public"], host)
    fewer = {p: t for p, t in FILES.items() if not p.startswith("crowdsec/")}
    bundle.publish(core["target"], fewer, core["key"])
    install.LocalDirectory(core["target"]).install(fewer)
    bundle.commit(core["target"])
    result = bundle.pull(serving(core["target"]), core["public"], host)
    assert result["removed"] == ["crowdsec/parsers/s02-enrich/aegis-health.yaml"]
    assert not (host / "crowdsec/parsers/s02-enrich/aegis-health.yaml").exists()


@pytest.mark.parametrize("where", ["/v1/rules/manifest", "/v1/rules/manifest.sig", "/v1/rules/files/falco/aegis_overrides.yaml"])
def test_one_changed_byte_anywhere_is_refused_and_the_rules_in_place_stay(core, tmp_path, where):
    host = tmp_path / "host-rules"
    bundle.pull(serving(core["target"]), core["public"], host)
    newer = {**FILES, "falco/aegis_overrides.yaml": "- macro: ours\n  condition: (proc.name = shred)\n"}
    bundle.publish(core["target"], newer, core["key"])
    install.LocalDirectory(core["target"]).install(newer)
    bundle.commit(core["target"])

    def flip(path, data):
        return data[:-2] + bytes([data[-2] ^ 1]) + data[-1:] if path == where else data

    with pytest.raises(bundle.Refused):
        bundle.pull(serving(core["target"], flip), core["public"], host)
    assert {p: (host / p).read_text() for p in FILES} == FILES, "a refused pull changed the rules in place"
    # Untouched, the same publication is taken.
    assert bundle.pull(serving(core["target"]), core["public"], host)["changed"] == ["falco/aegis_overrides.yaml"]


def test_a_manifest_signed_with_another_key_is_refused(core, tmp_path):
    _, stranger = keypair(tmp_path / "other")
    with pytest.raises(bundle.Refused, match="does not verify"):
        bundle.pull(serving(core["target"]), stranger, tmp_path / "host-rules")
    assert not (tmp_path / "host-rules").exists()


def test_a_signature_made_for_something_else_does_not_verify(core, tmp_path):
    # The same key, the same bytes, but signed for another purpose ("file", ssh-keygen's usual one).
    manifest = (core["target"] / bundle.MANIFEST).read_bytes()
    private, document = tmp_path / "private", tmp_path / "doc"
    private.write_text(core["key"].read_text())
    private.chmod(0o600)
    document.write_bytes(manifest)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(private), "-n", "file", str(document)],
                   check=True, capture_output=True, stdin=subprocess.DEVNULL)
    with pytest.raises(bundle.Refused):
        bundle.verify(manifest, (tmp_path / "doc.sig").read_bytes(), core["public"])
    bundle.verify(manifest, (core["target"] / bundle.SIGNATURE).read_bytes(), core["public"])   # the real one does


@pytest.mark.parametrize("path", ["../outside.yaml", "/etc/passwd", "candidate/x/READY", "falco/../../up.yaml", "manifest.json"])
def test_a_signed_manifest_naming_a_path_outside_the_detectors_folders_is_refused(core, tmp_path, path):
    target = tmp_path / "evil-core"
    files = {**FILES, path: "x\n"}
    manifest = bundle.build_manifest(files)
    signature = bundle.sign(manifest, core["key"])

    def fetch(name):
        return {"/v1/rules/manifest": manifest, "/v1/rules/manifest.sig": signature}.get(name, b"x\n")

    with pytest.raises(bundle.Refused, match="outside the detectors' folders"):
        bundle.pull(fetch, core["public"], tmp_path / "host-rules")
    assert not (tmp_path / "host-rules").exists() and not target.exists()


def test_a_signing_failure_publishes_nothing(tmp_path):
    bad = tmp_path / "not-a-key"
    bad.write_text("this is not a private key\n")
    with pytest.raises(bundle.Refused, match="could not sign"):
        bundle.publish(tmp_path / "rules", FILES, bad)
    assert not (tmp_path / "rules").exists()


def test_the_manifest_lists_every_file_by_checksum_and_its_version_moves_with_any_of_them():
    first = json.loads(bundle.build_manifest(FILES))
    assert set(first["files"]) == set(FILES) and all(len(v) == 64 for v in first["files"].values())
    second = json.loads(bundle.build_manifest({**FILES, "wazuh/local_rules.xml": "<group name='other'/>\n"}))
    assert first["version"] != second["version"]
    assert bundle.build_manifest(dict(reversed(list(FILES.items())))) == bundle.build_manifest(FILES)


def test_the_puller_says_what_happened_and_never_raises(core, tmp_path, monkeypatch):
    from tune import pull
    secrets = tmp_path / "host-secrets"
    secrets.mkdir()
    monkeypatch.setattr(pull, "SECRETS", secrets)
    said = []
    assert pull.once("http://core.invalid", tmp_path / "host-rules", log=said.append) == "unreachable"
    assert "missing from the secrets folder" in said[-1]
    (secrets / "rules-token").write_text("t\n")
    (secrets / "rules-signing-key.pub").write_text(core["public"])
    monkeypatch.setattr(pull, "http_fetch", lambda url, token: serving(core["target"]))
    assert pull.once("http://core.invalid", tmp_path / "host-rules", log=said.append) == "installed"
    assert pull.once("http://core.invalid", tmp_path / "host-rules", log=said.append) == "unchanged"
    monkeypatch.setattr(pull, "http_fetch", lambda url, token: serving(core["target"], lambda path, data: data + b" "))
    assert pull.once("http://core.invalid", tmp_path / "host-rules", log=said.append) == "refused"
    assert "REFUSED" in said[-1] and "rules in place stay" in said[-1]

    def down(url, token):
        def fetch(path):
            raise OSError("connection refused")
        return fetch
    monkeypatch.setattr(pull, "http_fetch", down)
    assert pull.once("http://core.invalid", tmp_path / "host-rules", log=said.append) == "unreachable"
    assert {p: (tmp_path / "host-rules" / p).read_text() for p in FILES} == FILES
