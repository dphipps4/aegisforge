"""How rules travel between hosts: a signed manifest that each host pulls. Nothing connects in.

On the core host the tuning script, after its proofs, writes beside the rules it installs:

    manifest.json        {"version": ..., "files": {"falco/aegis_overrides.yaml": "<sha256>", ...}}
    manifest.json.sig    an OpenSSH signature over manifest.json (ssh-keygen -Y sign), made with the
                         key in the secrets folder, which only the core host holds

Intake serves the manifest, its signature and the files it lists. On every other host a puller
(tune/pull.py) fetches the manifest, checks the signature against the public key it was given,
fetches each file that differs, checks each against the checksum the SIGNED manifest states, and
only when every one matches writes them into that host's own rule volume. A changed byte anywhere
is a refusal, and the rules already in place stay.

OpenSSH's signatures because every part is a stock tool a person can run by hand, and neither image
gains a dependency: `ssh-keygen -Y verify -f allowed -I aegisforge -n aegisforge-rules -s manifest.json.sig < manifest.json`.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from tune import install

MANIFEST, SIGNATURE = "manifest.json", "manifest.json.sig"
NAMESPACE = "aegisforge-rules"       # a signature made for anything else does not verify
SIGNER = "aegisforge"
Run = Callable[..., "subprocess.CompletedProcess"]


class Refused(Exception):
    """The rules offered were not taken. Its text says exactly why."""


def checksum(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def build_manifest(files: dict[str, str]) -> bytes:
    sums = {path: checksum(text) for path, text in sorted(files.items())}
    version = checksum(json.dumps(sums, sort_keys=True))[:16]
    return (json.dumps({"version": version, "files": sums}, indent=1, sort_keys=True) + "\n").encode()


def _scratch() -> tempfile.TemporaryDirectory:
    # In memory where there is such a place: the signing key is copied here for one command.
    return tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None)


def sign(manifest: bytes, key: Path, run: Run = subprocess.run) -> bytes:
    """An OpenSSH signature over the manifest. The key is copied to a private file for the one command,
    because ssh-keygen refuses a key that others may read and a mounted secret often is one."""
    with _scratch() as tmp:
        private, document = Path(tmp, "key"), Path(tmp, MANIFEST)
        private.touch(mode=0o600)
        private.write_text(Path(key).read_text())
        document.write_bytes(manifest)
        done = run(["ssh-keygen", "-Y", "sign", "-f", str(private), "-n", NAMESPACE, str(document)],
                   capture_output=True, text=True, timeout=60)
        if done.returncode != 0:
            raise Refused(f"could not sign the manifest: {(done.stderr or done.stdout).strip()[:200]}")
        return Path(tmp, SIGNATURE).read_bytes()


def verify(manifest: bytes, signature: bytes, public_key: str, run: Run = subprocess.run) -> None:
    """Raise Refused unless the signature over these exact bytes was made by the holder of the key."""
    key = " ".join(public_key.split()[:2])          # "ssh-ed25519 AAAA...", without its comment
    if not key.startswith("ssh-") or len(key.split()) != 2:
        raise Refused("the public key for rules is not an OpenSSH public key")
    with _scratch() as tmp:
        allowed, sig = Path(tmp, "allowed"), Path(tmp, SIGNATURE)
        allowed.write_text(f'{SIGNER} namespaces="{NAMESPACE}" {key}\n')
        sig.write_bytes(signature)
        done = run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", SIGNER, "-n", NAMESPACE, "-s", str(sig)],
                   input=manifest, capture_output=True, timeout=60)
    if done.returncode != 0:
        raise Refused("the manifest's signature does not verify against this host's public key")


def publish(target: Path, files: dict[str, str], key: Path, run: Run = subprocess.run) -> str:
    """Sign a manifest of these files and stage it beside them (two .part files). Returns its version.
    Nothing a reader sees changes until commit(); a signing failure raises Refused before any install."""
    manifest = build_manifest(files)
    signature = sign(manifest, key, run)
    Path(target).mkdir(parents=True, exist_ok=True)
    for name, data in ((SIGNATURE + ".part", signature), (MANIFEST + ".part", manifest)):
        Path(target, name).write_bytes(data)
    return json.loads(manifest)["version"]


def commit(target: Path) -> None:
    """Put the signed manifest in place, the signature first: a reader never sees a manifest without one."""
    for name in (SIGNATURE, MANIFEST):
        Path(target, name + ".part").replace(Path(target, name))


def safe_paths(manifest: dict) -> dict[str, str]:
    """The files a manifest lists, refused unless every one sits inside a detector's own folder."""
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise Refused("the manifest lists no files")
    for path, want in files.items():
        parts = Path(path).parts
        if (not isinstance(path, str) or not isinstance(want, str) or Path(path).is_absolute() or ".." in parts
                or not parts or parts[0] not in install.OWNED):
            raise Refused(f"the manifest names a path outside the detectors' folders: {path!r}")
    return files


Fetch = Callable[[str], bytes]


def pull(fetch: Fetch, public_key: str, target: Path, run: Run = subprocess.run) -> dict:
    """Fetch, check and install. Returns the installer's result with the version. Raises Refused, and
    writes nothing, when the signature or any one checksum is wrong."""
    manifest_bytes = fetch("/v1/rules/manifest")
    verify(manifest_bytes, fetch("/v1/rules/manifest.sig"), public_key, run)
    manifest = json.loads(manifest_bytes)
    files: dict[str, str] = {}
    for path, want in safe_paths(manifest).items():
        local = Path(target, path)
        if local.is_file() and checksum(local.read_bytes()) == want:
            files[path] = local.read_text()
            continue
        data = fetch("/v1/rules/files/" + path)
        if checksum(data) != want:
            raise Refused(f"{path} is not the file the signed manifest lists (its checksum differs)")
        files[path] = data.decode()
    result = install.LocalDirectory(target).install(files)
    return {**result, "version": manifest.get("version", "")}
