"""Install a proven set on this host: copy by checksum into a directory.

A file is written only when its content differs, so an unchanged file is never rewritten (a rewrite
with identical content is what the file-integrity monitor would otherwise report). A file of ours
that is no longer rendered is removed. The result is {"changed": [paths], "unchanged": [paths],
"removed": [paths], "servers": {...}}.

There is one installer. Rules used to be pushed to the other servers over SSH from here; they are
now pulled by each host as a signed manifest (tune/bundle.py, tune/pull.py), so nothing on any
host accepts a connection for tuning.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Protocol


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
