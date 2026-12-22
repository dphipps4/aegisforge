"""Better Stack incidents, ported from the source's incident sender.

Secret file channels/betterstack:
    token=<API token>   requester_email=<address, optional>   incidents_url=<default https://incidents.betterstack.com>

What it does, and why:
  trip          opens an incident that PHONES the on-call person (when the channel row's setting
                call_on_ladder is true, which is the default) and remembers its id.
  hold, auto_release, rotate, failover, release_timer_failed
                open an incident that pushes and does not phone. A deadline expiring is not an all-clear,
                so an auto-release leaves the trip's incident open.
  release       resolves every incident the trip opened. A 409 means it was already resolved and counts as
                success. An id that failed is kept so the next release tries again.
  alert         a detector alert: an incident that does not phone, once per rule per cooldown (default
                900 seconds). The cooldown starts only after Better Stack accepted the incident, so a failed
                send is retried by the next alert instead of being silenced for 15 minutes.
  test, drill   a clearly marked DRILL incident that resolves itself at once and never touches a real one.

Every outbound text passes through the scrub function. Incident ids live in a plain file in the state
directory; a link or a non-file there is never written or removed.
"""
from __future__ import annotations

import os
import re
import threading
import time
import urllib.error
from pathlib import Path

from aegis_scrub import evidence, scrub

from .base import Channel, Message, clamp_int, post_json

DEFAULT_INCIDENTS_URL = "https://incidents.betterstack.com"
TIMEOUT_SECONDS = 8
DEFAULT_COOLDOWN = 900
OPENS_WITHOUT_PHONE = {"hold", "auto_release", "rotate", "failover", "release_timer_failed"}


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name or "unknown")[:80]


def _bearer_post(url: str, token: str, payload: dict, timeout: float) -> dict:
    return post_json(url, payload, {"Authorization": f"Bearer {token}"}, timeout)


class BetterStack(Channel):
    name = "betterstack"

    def __init__(self, secret_dir, state_dir, clock=time.time, post=_bearer_post):
        super().__init__(secret_dir)
        self.state_dir = Path(state_dir)
        self.clock = clock
        self.post = post
        self.lock = threading.Lock()

    # -- secret file --------------------------------------------------------------------------
    def configured(self) -> bool:
        return bool(self.secrets().get("token"))

    def _api(self, s: dict) -> str:
        return (s.get("incidents_url") or DEFAULT_INCIDENTS_URL).rstrip("/") + "/api/v3/incidents"

    # -- incident ids -------------------------------------------------------------------------
    def _ids_path(self, server: str) -> Path:
        return self.state_dir / f"betterstack-incident-{_safe(server) or 'all'}"

    def _read_ids(self, path: Path) -> list[str]:
        try:
            if path.is_symlink() or not path.is_file():
                return []
            return [line.strip() for line in path.read_text().splitlines() if line.strip()]
        except OSError:
            return []

    def _write_ids(self, path: Path, ids: list[str]) -> None:
        """Keep the ids, or remove the file when none are left. Only ever a plain file."""
        try:
            if path.is_symlink() or (path.exists() and not path.is_file()):
                return
            if ids:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("\n".join(ids) + "\n")
                path.chmod(0o600)
            else:
                path.unlink(missing_ok=True)
        except OSError:
            pass

    # -- payloads -----------------------------------------------------------------------------
    def _payload(self, msg: Message, s: dict, settings: dict) -> dict:
        secrets = list(s.values())
        server = scrub(msg.server or "unknown", secrets)
        ev = evidence(msg.evidence or msg.body, secrets)
        title = scrub(msg.title, secrets)
        email = s.get("requester_email")
        base = {"requester_email": email} if email else {}
        if msg.kind == "test":
            return {**base, "name": f"[DRILL] notification test on {server}"[:120],
                    "summary": "DRILL: a test of the notification path. Nothing happened.",
                    "description": "This is a drill, not a real event. It resolves itself at once.",
                    "call": False, "push": False}
        if msg.kind == "ladder":
            call = msg.event == "trip" and bool(settings.get("call_on_ladder", True))
            return {**base, "name": f"{title}"[:120], "summary": (f"{title}: {msg.body}" if msg.body else title)[:240],
                    "description": (f"Server: {server}\nEvent: {scrub(msg.event, secrets)}\n\n{scrub(msg.body, secrets)}"
                                    + (f"\n\nFirst evidence lines:\n{ev}" if ev and ev != msg.body else "")).strip(),
                    "call": call, "push": True}
        rule = scrub(msg.rule_id or "unknown", secrets)
        return {**base, "name": f"{msg.detector.upper()} L{msg.level} {title}"[:120],
                "summary": f"{msg.detector} level {msg.level}, rule {rule} on {server}: {title}"[:240],
                "description": f"Server: {server}\nRule: {rule}\nLevel: {msg.level}\n\n{ev}",
                # An alert rings only when it says it must be heard at once: a sealed or restarted Vault.
                "call": bool(msg.urgent) and bool(settings.get("call_on_watch", True)), "push": True}

    # -- sending ------------------------------------------------------------------------------
    def send(self, msg: Message, settings: dict) -> tuple[bool, str]:
        s = self.secrets()
        token = s.get("token", "")
        if not token:
            return False, "betterstack: off"
        api = self._api(s)
        with self.lock:
            if msg.kind == "test" or (msg.kind == "ladder" and msg.event == "drill"):
                return self._drill(api, token, msg, s, settings)
            if msg.kind == "ladder" and msg.event == "release":
                return self._release(api, token, msg)
            if msg.kind == "ladder":
                answer = self.post(api, token, self._payload(msg, s, settings), TIMEOUT_SECONDS)
                incident_id = str((answer.get("data") or {}).get("id", ""))
                if msg.event == "trip" and incident_id:
                    path = self._ids_path(msg.server)
                    self._write_ids(path, self._read_ids(path) + [incident_id])
                return True, f"betterstack: {msg.event} incident opened"
            return self._alert(api, token, msg, s, settings)

    def _alert(self, api, token, msg, s, settings) -> tuple[bool, str]:
        if msg.rule_id in {str(r) for r in settings.get("skip_rules") or []}:
            return False, "betterstack: skipped, the ladder opens its own incident for this rule"
        cooldown = clamp_int(settings.get("cooldown_seconds"), 60, 86400, DEFAULT_COOLDOWN)
        marker = self.state_dir / "betterstack-cooldown" / _safe(f"{msg.detector}_{msg.rule_id}")
        now = self.clock()
        try:
            if marker.is_file() and not marker.is_symlink() and now - marker.stat().st_mtime < cooldown:
                return False, "betterstack: skipped, this rule opened an incident recently"
        except OSError:
            pass
        self.post(api, token, self._payload(msg, s, settings), TIMEOUT_SECONDS)  # raises: no cooldown is kept
        try:
            marker.parent.mkdir(parents=True, exist_ok=True)
            if not marker.is_symlink():
                marker.touch()
                os.utime(marker, (now, now))
        except OSError:
            pass
        return True, "betterstack: incident opened"

    def _drill(self, api, token, msg, s, settings) -> tuple[bool, str]:
        answer = self.post(api, token, self._payload(Message("test", msg.title, msg.body, server=msg.server), s, settings),
                           TIMEOUT_SECONDS)
        incident_id = str((answer.get("data") or {}).get("id", ""))
        if incident_id:
            self._resolve([incident_id], api, token, "drill")  # its own id only, never the stored ones
        return True, "betterstack: drill opened and resolved"

    def _resolve(self, ids: list[str], api: str, token: str, who: str) -> list[str]:
        """Resolve each id. A 409 is success. Returns the ids that failed, to be kept for a retry."""
        left = []
        for incident_id in ids:
            try:
                self.post(f"{api}/{incident_id}/resolve", token, {"resolved_by": who}, TIMEOUT_SECONDS)
            except urllib.error.HTTPError as exc:
                if exc.code != 409:
                    left.append(incident_id)
            except Exception:  # noqa: BLE001 - kept for the next release
                left.append(incident_id)
        return left

    def _release(self, api, token, msg) -> tuple[bool, str]:
        if msg.server:
            paths = [self._ids_path(msg.server)]
        else:
            paths = sorted(self.state_dir.glob("betterstack-incident-*")) if self.state_dir.is_dir() else []
        resolved, failed = 0, 0
        for path in paths:
            ids = self._read_ids(path)
            left = self._resolve(ids, api, token, "ladder release (a person lifted it)") if ids else []
            self._write_ids(path, left)
            resolved += len(ids) - len(left)
            failed += len(left)
        if failed:
            raise RuntimeError(f"betterstack: {failed} incident(s) could not be resolved and are kept for a retry")
        return True, f"betterstack: resolved {resolved} incident(s)"
