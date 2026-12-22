"""Install a proven set. Two implementations behind one interface:

  LocalDirectory  copies by checksum into a directory (used by tests and by --render-only style runs)
  Remote          rsync -c over SSH to each server role, then a reload command per detector, behind
                  the deploy-in-progress marker so the drift check waits. One SSH session per server.

Both write a file only when its content differs, so an unchanged file is never rewritten (a
rewrite with identical content is what the file-integrity monitor would otherwise report).
An installer returns {"changed": [paths], "unchanged": [paths], "servers": {...}} (the local one
also "removed": files of ours no longer rendered) and raises
InstallError, naming the server, when a server fails; servers after it are left on their previous files.
"""
from __future__ import annotations

import hashlib
import shlex
import tempfile
from pathlib import Path
from typing import Callable, Protocol

MARKER = "/run/aegisforge-deploying"

# Which rendered files go to which server roles, and which detector each belongs to.
DEST_ROOT = "/etc/aegisforge/rendered/"
LAYOUT: dict[str, dict] = {
    "falco": {"prefix": "falco/", "roles": ["web", "data", "security"]},
    "crowdsec": {"prefix": "crowdsec/", "roles": ["security"]},
    "wazuh": {"prefix": "wazuh/", "roles": ["security"]},
}
# The web ban's settings are read by the firewall bouncer on the servers that take public traffic or hold data.
BAN_FILES = {"roles": ["web", "data"], "path": "crowdsec/web-bans.json"}
RELOAD = {
    "falco": "docker kill --signal=SIGHUP aegis-falco",
    "crowdsec": "docker exec aegis-crowdsec kill -HUP 1",
    "wazuh": "docker exec aegis-wazuh-manager /var/ossec/bin/wazuh-control restart",
}


class InstallError(Exception):
    pass


class Installer(Protocol):
    def install(self, files: dict[str, str]) -> dict: ...


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# The folders of an install target that hold only rendered files, one per detector.
OWNED = ("falco", "wazuh", "crowdsec")


class LocalDirectory:
    def __init__(self, target: str | Path):
        self.target = Path(target)

    def install(self, files: dict[str, str]) -> dict:
        changed, unchanged = [], []
        for path, text in sorted(files.items()):
            dest = self.target / path
            if dest.is_file() and sha256(dest.read_text()) == sha256(text):
                unchanged.append(path)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            staging = dest.with_name(dest.name + ".part")
            staging.write_text(text)
            staging.replace(dest)
            changed.append(path)
        # A file of ours that is no longer rendered goes: a lesson switched off must stop applying.
        # Only inside the detectors' own folders; anything else in the target is not ours to touch.
        removed = []
        for top in OWNED:
            root = self.target / top
            for old in sorted(p for p in root.rglob("*") if p.is_file()) if root.is_dir() else []:
                rel = old.relative_to(self.target).as_posix()
                if rel not in files and not rel.endswith(".part"):
                    old.unlink()
                    removed.append(rel)
        return {"changed": changed, "unchanged": unchanged, "removed": removed,
                "servers": {"local": {"changed": changed, "removed": removed}}}


Run = Callable[[list[str]], tuple[int, str]]


def default_run(argv: list[str]) -> tuple[int, str]:
    import subprocess
    done = subprocess.run(argv, capture_output=True, text=True, timeout=300)
    return done.returncode, done.stdout + done.stderr


class Remote:
    """hosts maps a role to the name SSH connects to. The runner takes an argv and returns (code, output).

    The runner takes an argv and returns (code, output); tests pass a fake. Written for the real
    servers but exercised only with a fake runner until they exist."""

    def __init__(self, hosts: dict[str, str], user: str = "aegis-tune", key: str | None = None,
                 runner: Run = default_run, reload: dict[str, str] | None = None, dest_root: str = DEST_ROOT):
        self.hosts, self.user, self.key, self.run = hosts, user, key, runner
        self.dest_root = dest_root
        self.reload = {**RELOAD, **(reload or {})}

    def _ssh_options(self, role: str, control_dir: str) -> list[str]:
        options = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ControlMaster=auto",
                   "-o", "ControlPersist=120", "-o", f"ControlPath={control_dir}/{role}.sock"]
        return options + (["-i", self.key] if self.key else [])

    def plan(self, files: dict[str, str]) -> dict[str, dict[str, list[str]]]:
        """role -> detector -> the rendered paths that server gets."""
        plan: dict[str, dict[str, list[str]]] = {}
        for detector, rule in LAYOUT.items():
            paths = [p for p in sorted(files) if p.startswith(rule["prefix"])]
            for role in rule["roles"]:
                if paths:
                    plan.setdefault(role, {})[detector] = paths
        for role in BAN_FILES["roles"]:
            if BAN_FILES["path"] in files:
                plan.setdefault(role, {}).setdefault("crowdsec", []).append(BAN_FILES["path"])
        return plan

    def install(self, files: dict[str, str]) -> dict:
        servers: dict[str, dict] = {}
        changed_all: set[str] = set()
        with tempfile.TemporaryDirectory() as control:
            for role, detectors in sorted(self.plan(files).items()):
                host = self.hosts[role]
                target = f"{self.user}@{host}"
                ssh = ["ssh", *self._ssh_options(role, control), target]
                marked = False
                try:
                    code, out = self.run([*ssh, f"touch {MARKER}"])
                    if code:
                        raise InstallError(f"{role}: could not set the deploy marker: {out.strip()[:200]}")
                    marked = True
                    changed_here: list[str] = []
                    for detector, paths in detectors.items():
                        with tempfile.TemporaryDirectory() as stage:
                            for path in paths:
                                (Path(stage) / path).parent.mkdir(parents=True, exist_ok=True)
                                (Path(stage) / path).write_text(files[path])
                            # "/./" marks where the relative path starts, so sub-folders are kept under the root
                            rsync = ["rsync", "-rlc", "--relative", "--itemize-changes", "--no-perms",
                                     "--chmod=D755,F644",
                                     "-e", "ssh " + " ".join(shlex.quote(a) for a in self._ssh_options(role, control)),
                                     *[f"{stage}/./{p}" for p in paths], f"{target}:{self.dest_root}"]
                            code, out = self.run(rsync)
                            if code:
                                raise InstallError(f"{role}: rsync of the {detector} files failed: {out.strip()[:200]}")
                            moved = [line for line in out.splitlines() if line.startswith((">f", "<f", "cf"))]
                            if moved:
                                changed_here += paths
                                code, out = self.run([*ssh, self.reload[detector]])
                                if code:
                                    raise InstallError(f"{role}: reloading {detector} failed: {out.strip()[:200]}")
                    servers[role] = {"changed": sorted(set(changed_here))}
                    changed_all.update(changed_here)
                except InstallError as error:
                    servers[role] = {"error": str(error)}
                    raise InstallError(f"{error} (servers already done: "
                                       f"{', '.join(r for r, s in servers.items() if 'error' not in s) or 'none'})") from error
                finally:
                    if marked:
                        self.run([*ssh, f"rm -f {MARKER}"])
        return {"changed": sorted(changed_all), "unchanged": sorted(set(files) - changed_all), "servers": servers}
