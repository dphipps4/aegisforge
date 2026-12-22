"""The watches: two things no detector sees, checked on a timer and told through intake.

  VAULT   Is it sealed, did its container restart or get killed for memory, is its request rate or its
          rate of refusals far from normal, is its memory near its limit. A sealed or restarted Vault
          PHONES the on-call person; the rest are told without a call. Nothing from the audit log but
          a count per minute is ever read into a variable: no path, token or body.

  DRIFT   Does every file a deploy put on this host still hold what the deploy put there. Wazuh's file
          watch records that a file changed; this holds the verdict, by hash, against a record made at
          the end of the deploy. A new file under a watched folder is drift too: persistence is how an
          intruder stays.

Every setting is an environment variable, so the same file serves any host:

  AEGIS_HOST_NAME                 this host's name in what is told                    (host)
  AEGIS_INTAKE_URL                where intake listens                                (http://intake:8480)
  AEGIS_SECRETS_DIR               holds intake-token                                  (/run/aegisforge)
  AEGIS_WATCH_STATE_DIR           the only place this writes                          (/var/lib/aegisforge)
  AEGIS_WATCH_INTERVAL            seconds between rounds                              (60)

  AEGIS_WATCH_VAULT_URL           Vault's address; empty switches the Vault watch off ()
  AEGIS_WATCH_VAULT_CA            the certificate to trust for it                     ()
  AEGIS_WATCH_VAULT_AUDIT_LOG     its audit log, mounted read-only                    (/vault-audit/audit.log)

  Three readings need Docker's socket: the container's restart count, whether it was killed for memory,
  and its memory use; so does restarting a container that unseals Vault. The compose service is given
  NO socket, on purpose (holding it is being root on the host), so there those readings are unknown and
  raise nothing; a restarted or killed Vault comes up sealed, which is seen and phoned. Run this file on
  the host itself (a timer, as root) to have them:
  AEGIS_DOCKER_SOCKET             Docker's socket                                     (/var/run/docker.sock)
  AEGIS_WATCH_VAULT_CONTAINER     Vault's container                                   (aegis-vault)
  AEGIS_WATCH_UNSEAL_CONTAINER    a container that unseals Vault when restarted; empty: only tell ()

  AEGIS_WATCH_DRIFT_ROOTS         folders to hold to the record, colon-separated; empty switches it off ()
  AEGIS_WATCH_DRIFT_EVERY         seconds between drift checks                        (300)

Commands:  aegis_watch.py            run forever
           aegis_watch.py once       one round, then exit
           aegis_watch.py drift deploying | record | check
                                     a deploy says it started; a deploy records what it left; print the differences

Standard library only. Every failure is printed and swallowed: one broken source never hides the others.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
import tempfile
import time
import urllib.request
from collections import namedtuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

RATE_PER_MINUTE = 1000
RATE_MINUTES_NEEDED = 2
RATE_WINDOW = 3
MEMORY_PERCENT = 75.0
MEMORY_RUNS_NEEDED = 5
DENIED_PER_MINUTE = 50
DENIED_MINUTES_NEEDED = 3
COOLDOWN_SECONDS = 900
UNSEAL_RETRY_SECONDS = 300
KEEP_MINUTES = 12
DEPLOY_GRACE = 3600
DRIFT_RETELL_SECONDS = 6 * 3600

KEY_SEALED = "vault-sealed-or-restarted"
KEY_RATE = "vault-request-rate"
KEY_MEMORY = "vault-memory"
KEY_REFUSALS = "vault-refusals"
KEY_DRIFT = "drift"

#: key, call (True phones the on-call person), summary (counts, states and file names only).
Alert = namedtuple("Alert", ["key", "call", "summary"])


@dataclass
class Settings:
    host: str = "host"
    intake_url: str = "http://intake:8480"
    secrets_dir: Path = Path("/run/aegisforge")
    state_dir: Path = Path("/var/lib/aegisforge")
    interval: int = 60
    vault_url: str = ""
    vault_ca: str = ""
    vault_container: str = "aegis-vault"
    vault_audit_log: Path = Path("/vault-audit/audit.log")
    unseal_container: str = ""
    docker_socket: str = "/var/run/docker.sock"
    drift_roots: list[str] = field(default_factory=list)
    drift_every: int = 300

    @classmethod
    def from_env(cls, env=os.environ) -> "Settings":
        def number(name: str, default: int) -> int:
            try:
                return max(1, int(env.get(name, default)))
            except ValueError:
                return default
        return cls(
            host=env.get("AEGIS_HOST_NAME", "host"),
            intake_url=env.get("AEGIS_INTAKE_URL", "http://intake:8480").rstrip("/"),
            secrets_dir=Path(env.get("AEGIS_SECRETS_DIR", "/run/aegisforge")),
            state_dir=Path(env.get("AEGIS_WATCH_STATE_DIR", "/var/lib/aegisforge")),
            interval=number("AEGIS_WATCH_INTERVAL", 60),
            vault_url=env.get("AEGIS_WATCH_VAULT_URL", "").rstrip("/"),
            vault_ca=env.get("AEGIS_WATCH_VAULT_CA", ""),
            vault_container=env.get("AEGIS_WATCH_VAULT_CONTAINER", "aegis-vault"),
            vault_audit_log=Path(env.get("AEGIS_WATCH_VAULT_AUDIT_LOG", "/vault-audit/audit.log")),
            unseal_container=env.get("AEGIS_WATCH_UNSEAL_CONTAINER", ""),
            docker_socket=env.get("AEGIS_DOCKER_SOCKET", "/var/run/docker.sock"),
            drift_roots=[r for r in env.get("AEGIS_WATCH_DRIFT_ROOTS", "").split(":") if r],
            drift_every=number("AEGIS_WATCH_DRIFT_EVERY", 300),
        )

    @property
    def state_file(self) -> Path:
        return self.state_dir / "watch-state.json"

    @property
    def manifest(self) -> Path:
        return self.state_dir / "drift-manifest.json"

    @property
    def marker(self) -> Path:
        return self.state_dir / "deploying"


# ---------------------------------------------------------------------------------------------------------
# Vault: pure logic. No clock, no files, no processes.
# ---------------------------------------------------------------------------------------------------------
def minute_of(stamp: str) -> str:
    """'2026-12-13T07:15:42.123Z' -> '2026-12-13T07:15' (Vault logs UTC)."""
    return stamp[:16]


def count_line(line: bytes | str, minutes: dict[str, list[int]]) -> None:
    """Add one audit-log line to the per-minute counts [requests, permission-denied responses].

    Only the line's type, time and whether its error says "permission denied" are looked at; nothing else
    is read into a variable, kept or returned. A line that is not JSON is ignored."""
    try:
        entry = json.loads(line)
        kind = entry.get("type")
        stamp = entry.get("time")
        if not isinstance(stamp, str) or len(stamp) < 16 or kind not in ("request", "response"):
            return
        bucket = minutes.setdefault(minute_of(stamp), [0, 0])
        if kind == "request":
            bucket[0] += 1
        else:
            error = entry.get("error")
            if isinstance(error, str) and "permission denied" in error.lower():
                bucket[1] += 1
    except (ValueError, AttributeError):
        return


def minute_key(now: datetime, back: int) -> str:
    return (now - timedelta(minutes=back)).strftime("%Y-%m-%dT%H:%M")


def merge_minutes(old: dict[str, list[int]], new: dict[str, list[int]], now: datetime) -> dict[str, list[int]]:
    """Add the new counts to the remembered ones and forget minutes older than KEEP_MINUTES."""
    merged = {k: [int(v[0]), int(v[1])] for k, v in old.items()}
    for key, (requests, denied) in new.items():
        bucket = merged.setdefault(key, [0, 0])
        bucket[0] += requests
        bucket[1] += denied
    oldest = minute_key(now, KEEP_MINUTES - 1)
    return {k: v for k, v in merged.items() if k >= oldest}


def rate_fires(minutes: dict[str, list[int]], now: datetime) -> tuple[bool, int]:
    """2 of the last 3 minutes (the current one included) at 1,000 requests or more."""
    counts = [minutes.get(minute_key(now, back), [0, 0])[0] for back in range(RATE_WINDOW)]
    hot = sum(1 for c in counts if c >= RATE_PER_MINUTE)
    return hot >= RATE_MINUTES_NEEDED, max(counts)


def refusals_fire(minutes: dict[str, list[int]], now: datetime) -> tuple[bool, int]:
    """50 or more permission-denied responses in each of the last 3 consecutive minutes."""
    counts = [minutes.get(minute_key(now, back), [0, 0])[1] for back in range(DENIED_MINUTES_NEEDED)]
    return all(c >= DENIED_PER_MINUTE for c in counts), min(counts)


def memory_streak(streak: int, percent: float | None) -> int:
    """Consecutive rounds above 75%. An unreadable round leaves the streak as it was."""
    if percent is None:
        return streak
    return streak + 1 if percent > MEMORY_PERCENT else 0


def due(last_alert: dict[str, float], key: str, now_ts: float, cooldown: int = COOLDOWN_SECONDS) -> bool:
    """At most one alert per key per cooldown."""
    return now_ts - float(last_alert.get(key, 0)) >= cooldown


def evaluate(state: dict, obs: dict, now: datetime) -> tuple[list[Alert], dict]:
    """Decide the alerts from the saved state and what this round observed; return them with the new state.

    obs: sealed (True/False/None), restart_count (int/None), started_at (str/None), oom (bool/None),
    memory_percent (float/None), new_minutes ({minute: [requests, denied]})."""
    now_ts = now.timestamp()
    new = dict(state)
    minutes = merge_minutes(state.get("minutes", {}), obs.get("new_minutes", {}), now)
    new["minutes"] = minutes
    last_alert = dict(state.get("last_alert", {}))
    wanted: list[Alert] = []

    reasons = []
    if obs.get("sealed") is True:
        reasons.append("Vault is SEALED")
    prior_count = state.get("restart_count")
    count = obs.get("restart_count")
    if isinstance(prior_count, int) and isinstance(count, int) and count > prior_count:
        reasons.append(f"its container restarted ({count - prior_count} since the last check)")
    prior_start = state.get("started_at")
    if obs.get("oom") and prior_start and obs.get("started_at") and obs["started_at"] != prior_start:
        reasons.append("its container was killed for memory")
    if isinstance(count, int):
        new["restart_count"] = count
    if obs.get("started_at"):
        new["started_at"] = obs["started_at"]
    if reasons:
        wanted.append(Alert(KEY_SEALED, True, "; ".join(reasons)))

    fires, peak = rate_fires(minutes, now)
    if fires:
        wanted.append(Alert(KEY_RATE, False, f"{RATE_MINUTES_NEEDED} of the last {RATE_WINDOW} minutes at "
                            f"{RATE_PER_MINUTE}+ requests a minute (peak {peak})"))

    streak = memory_streak(int(state.get("memory_streak", 0)), obs.get("memory_percent"))
    new["memory_streak"] = streak
    if streak >= MEMORY_RUNS_NEEDED:
        percent = obs.get("memory_percent")
        shown = f" (now {percent:.0f}%)" if percent is not None else ""
        wanted.append(Alert(KEY_MEMORY, False, f"memory above {int(MEMORY_PERCENT)}% of its limit for "
                            f"{streak} rounds{shown}"))

    fires, low = refusals_fire(minutes, now)
    if fires:
        wanted.append(Alert(KEY_REFUSALS, False, f"{DENIED_PER_MINUTE}+ permission-denied responses a minute "
                            f"for {DENIED_MINUTES_NEEDED} minutes in a row (lowest {low})"))

    alerts = []
    for alert in wanted:
        if due(last_alert, alert.key, now_ts):
            last_alert[alert.key] = now_ts
            alerts.append(alert)
    new["last_alert"] = last_alert
    return alerts, new


def should_unseal(state: dict, sealed: bool | None, now_ts: float) -> bool:
    return sealed is True and now_ts - float(state.get("last_unseal", 0)) >= UNSEAL_RETRY_SECONDS


def read_new_lines(handle, offset: int | None, size: int, minutes: dict[str, list[int]]) -> int:
    """Count the complete lines after `offset` and return the new offset. No saved offset (first round)
    starts at the end: history is not counted. A file shorter than the offset was truncated by rotation:
    start again at 0."""
    if offset is None:
        return size
    if size < offset:
        offset = 0
    handle.seek(offset)
    position = offset
    while True:
        line = handle.readline()
        if not line or not line.endswith(b"\n"):
            break  # a half-written last line is read next round
        position += len(line)
        count_line(line, minutes)
    return position


# ---------------------------------------------------------------------------------------------------------
# Drift: pure logic over a file tree.
# ---------------------------------------------------------------------------------------------------------
def _digest(path: str) -> str:
    if os.path.islink(path):
        return "link:" + os.readlink(path)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def snapshot(roots: list[str]) -> dict[str, str]:
    """{absolute path: digest} for every file and symbolic link under each root."""
    out: dict[str, str] = {}
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            for name in sorted(filenames) + sorted(d for d in dirnames if os.path.islink(os.path.join(dirpath, d))):
                path = os.path.join(dirpath, name)
                try:
                    out[path] = _digest(path)
                except OSError as exc:
                    out[path] = f"unreadable:{exc.errno}"
    return out


def record(roots: list[str], manifest: Path, marker: Path | None = None) -> int:
    data = {"recorded_at": int(time.time()), "roots": roots, "files": snapshot(roots)}
    manifest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=manifest.parent, prefix=".manifest.")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, manifest)
    if marker and marker.exists():
        marker.unlink()
    return len(data["files"])


def differences(recorded: dict[str, str], now: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for path in sorted(set(recorded) | set(now)):
        if path not in now:
            out.append(("missing", path))
        elif path not in recorded:
            out.append(("new", path))
        elif recorded[path] != now[path]:
            out.append(("changed", path))
    return out


def deploying(marker: Path, now: float | None = None) -> bool:
    """A deploy started less than DEPLOY_GRACE ago and has not recorded yet."""
    try:
        started = marker.stat().st_mtime
    except OSError:
        return False
    return ((now or time.time()) - started) < DEPLOY_GRACE


def check(roots: list[str], manifest: Path, marker: Path | None = None) -> tuple[str, list[tuple[str, str]]]:
    """("deploying" | "no-record" | "ok" | "drift", the differences)."""
    if marker and deploying(marker):
        return "deploying", []
    try:
        data = json.loads(manifest.read_text())
    except (OSError, ValueError):
        return "no-record", []
    found = differences(data.get("files", {}), snapshot(roots))
    return ("drift" if found else "ok"), found


def drift_alert(state: dict, found: list[tuple[str, str]], now_ts: float) -> tuple[Alert | None, dict]:
    """Tell a set of differences once, again when the set changes, and again every six hours while it stands."""
    new = dict(state)
    if not found:
        new.pop("drift_seen", None)
        return None, new
    seen = hashlib.sha256(json.dumps(found).encode()).hexdigest()[:16]
    last = state.get("drift_seen") or {}
    if last.get("set") == seen and now_ts - float(last.get("at", 0)) < DRIFT_RETELL_SECONDS:
        return None, new
    new["drift_seen"] = {"set": seen, "at": now_ts}
    shown = ", ".join(f"{kind} {path}" for kind, path in found[:5])
    more = f", and {len(found) - 5} more" if len(found) > 5 else ""
    files = "1 file differs" if len(found) == 1 else f"{len(found)} files differ"
    return Alert(KEY_DRIFT, False, f"{files} from what the last deploy left: {shown}{more}"), new


# ---------------------------------------------------------------------------------------------------------
# Effects: each is small and swallowed on failure.
# ---------------------------------------------------------------------------------------------------------
def log(message: str) -> None:
    print(f"aegis-watch: {message}", file=sys.stderr, flush=True)


def read_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(path: Path, state: dict) -> None:
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        tmp.chmod(0o600)
        os.replace(tmp, path)
    except OSError as exc:
        log(f"cannot keep state in {path}: {exc}")


def seal_state(settings: Settings) -> bool | None:
    """True sealed, False unsealed, None unknown. The given certificate is trusted; a container reaches
    Vault by a name its certificate may not carry, so the name is not checked."""
    try:
        context = None
        if settings.vault_url.startswith("https://"):
            context = ssl.create_default_context(cafile=settings.vault_ca or None)
            context.check_hostname = False
        with urllib.request.urlopen(settings.vault_url + "/v1/sys/seal-status", timeout=5, context=context) as response:  # noqa: S310
            sealed = json.loads(response.read()).get("sealed")
        return sealed if isinstance(sealed, bool) else None
    except Exception as exc:  # noqa: BLE001
        log(f"seal state unreadable ({type(exc).__name__})")
        return None


class _SocketConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("docker", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def docker_api(settings: Settings, method: str, path: str, timeout: float = 20):
    """One request to Docker's own socket. Returns (status, parsed JSON or None)."""
    connection = _SocketConnection(settings.docker_socket, timeout)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        body = response.read()
        try:
            return response.status, json.loads(body) if body else None
        except ValueError:
            return response.status, None
    finally:
        connection.close()


def memory_percent(stats: dict) -> float | None:
    """What `docker stats` shows: use less the file cache, over the limit."""
    try:
        memory = stats["memory_stats"]
        used = memory["usage"] - (memory.get("stats") or {}).get("inactive_file", 0)
        return 100.0 * used / memory["limit"] if memory["limit"] else None
    except (KeyError, TypeError):
        return None


_said: set[str] = set()


def say_once(message: str) -> None:
    if message not in _said:
        _said.add(message)
        log(message)


def container_facts(settings: Settings, api=docker_api) -> dict:
    facts: dict = {"restart_count": None, "started_at": None, "oom": None, "memory_percent": None}
    if api is docker_api and not os.path.exists(settings.docker_socket):
        say_once("no Docker socket here: restart count, memory kill and memory use are not read; a sealed Vault still is")
        return facts
    name = urllib.request.quote(settings.vault_container, safe="")
    try:
        status, data = api(settings, "GET", f"/containers/{name}/json")
        if status == 200 and isinstance(data, dict):
            state = data.get("State") or {}
            facts.update(restart_count=int(data.get("RestartCount", 0)), oom=bool(state.get("OOMKilled")),
                         started_at=state.get("StartedAt"))
        else:
            log(f"Docker answered {status} for {settings.vault_container}")
    except Exception as exc:  # noqa: BLE001
        log(f"container state unreadable ({type(exc).__name__})")
    try:
        status, data = api(settings, "GET", f"/containers/{name}/stats?stream=false&one-shot=true", 30)
        if status == 200 and isinstance(data, dict):
            facts["memory_percent"] = memory_percent(data)
    except Exception as exc:  # noqa: BLE001
        log(f"container memory unreadable ({type(exc).__name__})")
    return facts


def new_audit_counts(settings: Settings, state: dict) -> tuple[dict[str, list[int]], int | None]:
    minutes: dict[str, list[int]] = {}
    try:
        with open(settings.vault_audit_log, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            offset = read_new_lines(handle, state.get("offset"), size, minutes)
        return minutes, offset
    except OSError as exc:
        log(f"audit log unreadable ({type(exc).__name__})")
        return minutes, state.get("offset")


def start_unseal(settings: Settings, api=docker_api) -> None:
    try:
        name = urllib.request.quote(settings.unseal_container, safe="")
        status, _ = api(settings, "POST", f"/containers/{name}/restart", 60)
        log(f"asked {settings.unseal_container} to unseal Vault (Docker answered {status})")
    except Exception as exc:  # noqa: BLE001
        log(f"unseal start failed ({type(exc).__name__})")


def send(settings: Settings, alert: Alert, opener=urllib.request.urlopen) -> bool:
    """Hand one alert to intake. Counts, states and file names only."""
    try:
        token = (settings.secrets_dir / "intake-token").read_text().strip()
        body = json.dumps({"server": settings.host, "rule": alert.key, "summary": alert.summary, "call": bool(alert.call)}).encode()
        request = urllib.request.Request(settings.intake_url + "/v1/watch", data=body, method="POST", headers={
            "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with opener(request, timeout=15) as response:
            return 200 <= getattr(response, "status", 200) < 300
    except Exception as exc:  # noqa: BLE001
        log(f"intake did not take {alert.key} ({type(exc).__name__})")
        return False


def run_once(settings: Settings, now: datetime | None = None, api=docker_api, opener=urllib.request.urlopen) -> list[Alert]:
    now = now or datetime.now(timezone.utc)
    state = read_state(settings.state_file)
    alerts: list[Alert] = []
    if settings.vault_url:
        sealed = seal_state(settings)
        minutes, offset = new_audit_counts(settings, state)
        obs = {"sealed": sealed, "new_minutes": minutes, **container_facts(settings, api)}
        alerts, new_state = evaluate(state, obs, now)
        if offset is not None:
            new_state["offset"] = offset
        if settings.unseal_container and should_unseal(state, sealed, now.timestamp()) and (
                api is not docker_api or os.path.exists(settings.docker_socket)):
            new_state["last_unseal"] = now.timestamp()
            start_unseal(settings, api)
        state = new_state
    if settings.drift_roots and now.timestamp() - float(state.get("drift_checked", 0)) >= settings.drift_every:
        state["drift_checked"] = now.timestamp()
        verdict, found = check(settings.drift_roots, settings.manifest, settings.marker)
        if verdict == "no-record" and not state.get("no_record_said"):
            state["no_record_said"] = True
            log("no deploy has been recorded yet: run `aegis_watch.py drift record` at the end of a deploy")
        if verdict in ("ok", "drift"):
            alert, state = drift_alert(state, found, now.timestamp())
            if alert:
                alerts.append(alert)
    write_state(settings.state_file, state)
    for alert in alerts:
        log(f"{alert.key}: {alert.summary}")
        send(settings, alert, opener)
    return alerts


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    settings = Settings.from_env()
    if argv[:1] == ["drift"]:
        command = argv[1] if len(argv) > 1 else ""
        if not settings.drift_roots:
            print("AEGIS_WATCH_DRIFT_ROOTS names no folder", file=sys.stderr)
            return 2
        if command == "deploying":
            settings.state_dir.mkdir(parents=True, exist_ok=True)
            settings.marker.write_text(str(int(time.time())))
            return 0
        if command == "record":
            print(f"recorded {record(settings.drift_roots, settings.manifest, settings.marker)} files")
            return 0
        if command == "check":
            verdict, found = check(settings.drift_roots, settings.manifest, settings.marker)
            for kind, path in found:
                print(f"DRIFT {kind} {path}")
            if verdict != "drift":
                print({"ok": "ok: every file matches the last recorded deploy",
                       "deploying": "a deploy is in progress: not checking",
                       "no-record": "no deploy has been recorded: run drift record"}[verdict])
            return 1 if verdict == "drift" else 0
        print("usage: aegis_watch.py drift deploying|record|check", file=sys.stderr)
        return 2
    if not settings.vault_url and not settings.drift_roots:
        log("nothing to watch: set AEGIS_WATCH_VAULT_URL or AEGIS_WATCH_DRIFT_ROOTS")
    while True:
        try:
            run_once(settings)
        except Exception as exc:  # noqa: BLE001
            log(f"a round failed ({type(exc).__name__})")
        if argv[:1] == ["once"]:
            return 0
        time.sleep(settings.interval)


if __name__ == "__main__":
    raise SystemExit(main())
