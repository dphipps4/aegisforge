"""What every channel shares: the message, the secret file, and one guarded HTTP post.

A channel's secret is a small file the installer renders from Vault into /run/aegisforge/channels/<name>.
It holds `key=value` lines (a bare single line is read as the key `_`). It is never passed on a command
line and never put in an environment variable. With no file, or an empty one, the channel is "off".
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

TIMEOUT_SECONDS = 8


@dataclass
class Message:
    """One thing to tell a person. `kind` is 'alert', 'ladder' or 'test'."""
    kind: str
    title: str
    body: str = ""
    level: int = 0
    detector: str = ""
    rule_id: str = ""
    server: str = ""
    event: str = ""          # the ladder event, for kind 'ladder'
    urgent: bool = False     # a ladder event that must be heard at once
    quiet: bool = False      # a test: must never wake anyone
    evidence: str = ""


def read_secrets(path: Path) -> dict[str, str]:
    """The key=value pairs in a secret file, or {} when it is absent, a link, or not a plain file."""
    try:
        if path.is_symlink() or not path.is_file():
            return {}
        text = path.read_text()
    except OSError:
        return {}
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if len(lines) == 1 and "=" not in lines[0]:
        return {"_": lines[0]}
    out: dict[str, str] = {}
    for line in lines:
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the bearer token to another address. Never follow one."""

    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def http_post(url: str, data: bytes, headers: dict[str, str], timeout: float = TIMEOUT_SECONDS) -> bytes:
    """One POST. Raises urllib.error.HTTPError on any non-2xx answer and URLError on no route."""
    if not url.startswith(("http://", "https://")):
        raise ValueError("channel address is not an http(s) URL")
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with _opener.open(request, timeout=timeout) as response:  # noqa: S310 - scheme checked above
        return response.read()


def post_json(url: str, payload: dict, headers: dict[str, str] | None = None,
              timeout: float = TIMEOUT_SECONDS) -> dict:
    merged = {"Content-Type": "application/json", **(headers or {})}
    raw = http_post(url, json.dumps(payload).encode(), merged, timeout)
    try:
        answer = json.loads(raw or b"{}")
    except ValueError:
        return {}
    return answer if isinstance(answer, dict) else {}


class Channel:
    """Base class. A subclass sets `name` and implements `configured` and `send`."""
    name = ""

    def __init__(self, secret_dir: Path | str):
        self.secret_path = Path(secret_dir) / self.name

    def secrets(self) -> dict[str, str]:
        return read_secrets(self.secret_path)

    def secret_values(self) -> list[str]:
        """Every value in the secret file, for the scrub function. For an address, its long path pieces too:
        a webhook's secret is the tail of its URL, and it can leak without the rest."""
        out = []
        for value in self.secrets().values():
            if not value:
                continue
            out.append(value)
            if value.startswith(("http://", "https://")):
                out += [piece for piece in value.split("://", 1)[1].split("/")[1:] if len(piece) >= 8]
        return out

    def configured(self) -> bool:
        raise NotImplementedError

    def send(self, msg: Message, settings: dict) -> tuple[bool, str]:
        """Deliver. Returns (delivered, detail); raises on failure. (False, why) means a deliberate skip."""
        raise NotImplementedError


def clamp_int(value, low: int, high: int, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def private_write(path: Path, text: str) -> None:
    """Write a small file atomically with mode 0600 (never into a link or a non-file)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise OSError(f"{path} is not a regular file")
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    os.replace(tmp, path)
