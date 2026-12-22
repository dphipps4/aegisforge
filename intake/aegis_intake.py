#!/usr/bin/env python3
"""AegisForge alert intake: one small HTTP service that receives from the three detectors, records each
event, and tells people through the switched-on channels.

    POST /v1/wazuh      the alert JSON that Wazuh's integration sends (see wazuh_integration.py)
    POST /v1/falco      falcosidekick's webhook JSON
    POST /v1/crowdsec   CrowdSec's notification JSON: one alert, a list of alerts, or a list of decisions
    POST /v1/rules/refused  a host's puller refused the rules offered (same read-only token); told to every channel
    GET  /v1/rules/...  the signed manifest of rules the tuning script published, its signature and the
                        files it lists, for the other hosts to pull (behind its own read-only token)
    POST /v1/ladder     a response-ladder event: trip, hold, release, auto_release, drill, rotate, failover,
                        release_timer_failed
    GET  /healthz       answers {"ok": true}; no token needed, tells nothing

Every POST carries the shared token, as `Authorization: Bearer <token>` or `X-Aegis-Token: <token>`. The
token is read from a file in /run/aegisforge on every request.

Telling a person never waits for the database. The channel settings are cached in memory and on disk. An
event the database cannot take is appended to a spool folder and written, in order and once, when the
database returns.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aegis_db import ChannelStore, Database, DatabaseDown, DatabaseRejected, Spool  # noqa: E402
from aegis_normalize import (BadEvent, alert_message, from_crowdsec, from_falco, from_wazuh,  # noqa: E402
                             ladder_message)
import aegis_hooks  # noqa: E402
from aegis_scrub import evidence, scrub  # noqa: E402
from channels import build_channels  # noqa: E402
from channels.base import Message  # noqa: E402

MAX_BODY = 1_000_000
log = logging.getLogger("aegis.intake")


@dataclass
class Config:
    token_file: Path = Path("/run/aegisforge/intake-token")
    secret_dir: Path = Path("/run/aegisforge/channels")
    dsn_file: Path = Path("/run/aegisforge/intake-db")
    roles_file: Path = Path("/etc/aegisforge/server-roles.json")
    state_dir: Path = Path("/var/lib/aegisforge/intake-state")
    spool_dir: Path = Path("/var/lib/aegisforge/intake-spool")
    cache_path: Path = Path("/var/lib/aegisforge/intake-channels.json")
    # The rules the core host published for the other hosts, and the read-only token that fetches them.
    # The consumer's own folder, for its hooks.yaml: what to call when the ladder trips and releases.
    config_dir: Path = Path("/config")
    rules_dir: Path = Path("/rules")
    rules_token_file: Path = Path("/run/aegisforge/rules-token")
    bind: str = "127.0.0.1"
    port: int = 8480
    deadline: float = 20.0          # seconds to wait for all channels of one event
    replay_interval: float = 15.0   # seconds between tries to write the spool

    @classmethod
    def from_env(cls) -> "Config":
        """Paths and the listen address only; no secret ever comes from the environment."""
        cfg = cls()
        for name in ("token_file", "secret_dir", "dsn_file", "roles_file", "state_dir", "spool_dir", "cache_path",
                     "rules_dir", "rules_token_file", "config_dir"):
            value = os.environ.get(f"AEGIS_INTAKE_{name.upper()}")
            if value:
                setattr(cfg, name, Path(value))
        cfg.bind = os.environ.get("AEGIS_INTAKE_BIND", cfg.bind)
        cfg.port = int(os.environ.get("AEGIS_INTAKE_PORT", cfg.port))
        return cfg


class Intake:
    def __init__(self, config: Config, db, channels: dict, store: ChannelStore, spool: Spool):
        self.config, self.db, self.channels, self.store, self.spool = config, db, channels, store, spool
        try:
            self.roles = json.loads(config.roles_file.read_text())
        except (OSError, ValueError):
            self.roles = {}

    # -- secrets and logging -------------------------------------------------------------------
    def secret_values(self) -> list[str]:
        values = [self.token()]
        for channel in self.channels.values():
            values += channel.secret_values()
        return values

    def say(self, text: str) -> None:
        """The only way anything is logged: scrubbed of every secret first."""
        log.info(scrub(text, self.secret_values()))

    def token(self) -> str:
        """The shared token, read raw from its file each time (it may contain =, so not the key=value reader)."""
        try:
            path = self.config.token_file
            return "" if path.is_symlink() or not path.is_file() else path.read_text().strip()
        except OSError:
            return ""

    # -- telling people --------------------------------------------------------------------------
    def _send_one(self, name: str, msg: Message, settings: dict) -> dict:
        channel = self.channels[name]
        try:
            if not channel.configured():
                return {"status": "off", "detail": f"{name}: no secret file, so it is off"}
            delivered, detail = channel.send(msg, settings)
            return {"status": "sent" if delivered else "skipped", "detail": scrub(detail, self.secret_values())}
        except Exception as exc:  # noqa: BLE001 - one channel failing must never stop another
            return {"status": "failed", "detail": scrub(f"{name}: {type(exc).__name__}: {exc}", self.secret_values())[:200]}

    def dispatch(self, msg: Message, ladder: bool = False) -> dict[str, dict]:
        """Send to every enabled channel the message qualifies for, each in its own thread and its own try."""
        # One scrub for the whole message, with every secret this service knows, before any channel sees it.
        known = self.secret_values()
        msg = replace(msg, title=scrub(msg.title, known), body=scrub(msg.body, known),
                      rule_id=scrub(msg.rule_id, known), server=scrub(msg.server, known),
                      evidence=evidence(msg.evidence, known))
        wanted = []
        for row in self.store.get():
            name = row.get("name")
            if name not in self.channels or not row.get("enabled"):
                continue
            if row.get("ladder_only") and not ladder:
                continue
            if not ladder and msg.level < int(row.get("min_level", 10)):
                continue
            wanted.append((name, row.get("settings") or {}))
        results: dict[str, dict] = {}
        if not wanted:
            return results
        pool = ThreadPoolExecutor(max_workers=len(wanted))
        futures = {pool.submit(self._send_one, name, msg, settings): name for name, settings in wanted}
        done, late = wait(futures, timeout=self.config.deadline)
        for future in done:
            results[futures[future]] = future.result()
        for future in late:
            results[futures[future]] = {"status": "failed", "detail": f"{futures[future]}: timed out"}
        pool.shutdown(wait=False)
        for name, result in sorted(results.items()):
            self.say(f"channel {name}: {result['status']} ({result['detail']})")
        return results

    # -- one event ---------------------------------------------------------------------------------
    def persist(self, alert) -> str:
        row = alert.row()
        try:
            if self.spool.pending():
                self.spool.append(row)  # keep order: the spool drains first
                return "spooled"
            self.db.insert_alert(row)
            return "written"
        except DatabaseRejected as exc:
            self.say(f"the database refused alert {alert.id}: {exc}")
            self.spool.reject_row(row)
            return "rejected"
        except Exception as exc:  # noqa: BLE001 - DatabaseDown and anything unforeseen: keep the event
            self.say(f"the database is not taking alerts ({type(exc).__name__}); spooled {alert.id}")
            self.spool.append(row)
            return "spooled"

    def handle(self, detector: str, payload) -> dict:
        parse = {"wazuh": from_wazuh, "falco": from_falco, "crowdsec": from_crowdsec}[detector]
        out, last = [], {}
        for alert in parse(payload, self.roles):
            results = self.dispatch(alert_message(alert))
            alert.told_channels = sorted(n for n, r in results.items() if r["status"] == "sent")
            if alert.state != "blocked":
                alert.state = "told" if alert.told_channels else "recorded"
            stored = self.persist(alert)
            # One line per alert, so that `aegis trace` and a person reading the log can follow one in.
            self.say(f"took {alert.detector} {alert.rule_id} L{alert.level} from {alert.server or 'a server'}: {alert.state}"
                     + (f", told {', '.join(alert.told_channels)}" if alert.told_channels else ""))
            out.append({"id": alert.id, "state": alert.state, "told": alert.told_channels, "stored": stored})
            last = results
        return {"alerts": out, "channels": last}

    def handle_ladder(self, payload, wait: bool = True) -> dict:
        """Tell every channel, then call the consumer's own hooks for a trip or a release. The channels
        come first and are answered for; the hooks run after (in the background when `wait` is false,
        so the ladder is never kept waiting), and one that fails is said on every channel by name."""
        msg = ladder_message(payload)
        out = {"event": msg.event, "channels": self.dispatch(msg, ladder=True)}
        if msg.event not in aegis_hooks.EVENTS:
            return out
        if wait:
            out["hooks"] = self.call_hooks(msg.event, msg.server)
        else:
            threading.Thread(target=self.call_hooks, args=(msg.event, msg.server), daemon=True).start()
            out["hooks"] = "started"
        return out

    def call_hooks(self, event: str, server: str) -> dict[str, str]:
        try:
            results = aegis_hooks.run(self.config.config_dir, event, server)
        except Exception as exc:  # noqa: BLE001 - nothing about a hook may break intake
            results = {"hooks.yaml": f"failed: {type(exc).__name__}"}
        failed = {name: why for name, why in results.items() if why != "ok"}
        if results:
            self.say(f"hooks for {event} on {server or 'a server'}: " + ", ".join(f"{n} {w}" for n, w in results.items()))
        if failed:
            self.dispatch(Message("alert", f"[aegisforge L12] A hook did not run on {event}",
                                  f"server: {server}\n" + "\n".join(f"{n}: {w}" for n, w in failed.items())
                                  + "\nThe containment itself is unchanged. Do this hook's work by hand.",
                                  level=12, detector="aegisforge", rule_id="hook-failed", server=server))
        return results

    def replay(self) -> int:
        """Write the spool to the database now. Called by the background loop."""
        written = self.spool.replay(self.db)
        if written:
            self.say(f"wrote {written} spooled alert(s) to the database")
        return written


def make_handler(intake: Intake):
    routes = {"/v1/wazuh": "wazuh", "/v1/falco": "falco", "/v1/crowdsec": "crowdsec"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "aegis-intake"

        def log_message(self, fmt, *args):  # the default access log is replaced by intake.say
            pass

        def _reply(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            expected = intake.token()
            header = self.headers.get("Authorization", "")
            given = header[7:] if header.lower().startswith("bearer ") else self.headers.get("X-Aegis-Token", "")
            return bool(expected) and hmac.compare_digest(given.encode(), expected.encode())

        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path == "/healthz":
                return self._reply(200, {"ok": True})
            if path.startswith("/v1/rules/"):
                return self._rules(path[len("/v1/rules/"):])
            self._reply(404, {"error": "not found"})

        def _rules_token_ok(self) -> bool:
            """Check the rules token, answering 503 or 401 itself when it is missing or wrong."""
            try:
                token_file = intake.config.rules_token_file
                expected = "" if token_file.is_symlink() or not token_file.is_file() else token_file.read_text().strip()
            except OSError:
                expected = ""
            if not expected:
                self._reply(503, {"error": "no rules token is installed, so no rules are served"})
                return False
            header = self.headers.get("Authorization", "")
            given = header[7:] if header.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(given.encode(), expected.encode()):
                self._reply(401, {"error": "bad token"})
                return False
            return True

        def _rules_refused(self) -> None:
            """A host's puller says it refused the rules it was offered: a wrong signature or a changed
            file. Half-applied tuning is itself a finding, so every channel hears it. It is told, not
            stored: the alert table holds the three detectors' alerts, and this is none of theirs."""
            if not self._rules_token_ok():
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length)) if 0 < length <= 4096 else {}
            except ValueError:
                payload = {}
            host = str(payload.get("host", ""))[:80] if isinstance(payload, dict) else ""
            reason = str(payload.get("reason", ""))[:300] if isinstance(payload, dict) else ""
            intake.say(f"rules refused on {host or 'a host'}: {reason}")
            results = intake.dispatch(Message("alert", f"[aegisforge L12] Rules refused on {host or 'a host'}",
                                              f"server: {host}\nThe rules offered were not installed and the rules in place stay.\n{reason}",
                                              level=12, detector="aegisforge", rule_id="rules-refused", server=host))
            self._reply(200, {"told": sorted(n for n, r in results.items() if r["status"] == "sent")})

        def _watch(self, payload) -> dict:
            """A watch (Vault, drift) found something no detector sees. Told, not stored, like a refused
            pull. `call` asks the phone channel to ring: a sealed or restarted Vault does."""
            if not isinstance(payload, dict) or not payload.get("rule") or not payload.get("summary"):
                raise BadEvent("a watch says rule and summary")
            server, rule = str(payload.get("server", ""))[:80], str(payload["rule"])[:60]
            summary, call = str(payload["summary"])[:600], payload.get("call") is True
            level = 12 if call else 10
            intake.say(f"watch {rule} on {server or 'a host'}: {summary}")
            results = intake.dispatch(Message("alert", f"[aegisforge L{level}] {summary}"[:160], f"server: {server}\nwatch: {rule}\n{summary}",
                                              level=level, detector="aegisforge", rule_id=f"watch:{rule}", server=server, urgent=call))
            return {"told": sorted(n for n, r in results.items() if r["status"] == "sent")}

        def _rules(self, name: str) -> None:
            """The rules the tuning script published for the other hosts: the signed manifest, its
            signature, and the files that manifest lists and no other. Read-only, behind its own token:
            a host that pulls rules cannot post an alert with it."""
            if not self._rules_token_ok():
                return
            folder = intake.config.rules_dir
            try:
                manifest = (folder / "manifest.json").read_bytes()
                if name == "manifest":
                    data = manifest
                elif name == "manifest.sig":
                    data = (folder / "manifest.json.sig").read_bytes()
                elif name.startswith("files/") and name[len("files/"):] in json.loads(manifest).get("files", {}):
                    data = (folder / name[len("files/"):]).read_bytes()
                else:
                    return self._reply(404, {"error": "not found"})
            except (OSError, ValueError):
                return self._reply(404, {"error": "no rules have been published"})
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path == "/v1/rules/refused":
                return self._rules_refused()
            if path not in routes and path not in ("/v1/ladder", "/v1/watch"):
                return self._reply(404, {"error": "not found"})
            if not intake.token():
                return self._reply(503, {"error": "no intake token is installed, so nothing is accepted"})
            if not self._authorized():
                return self._reply(401, {"error": "bad token"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY:
                    return self._reply(400, {"error": "body missing or over 1 MB"})
                payload = json.loads(self.rfile.read(length))
                if path == "/v1/watch":
                    result = self._watch(payload)
                elif path == "/v1/ladder":
                    result = intake.handle_ladder(payload, wait=False)
                else:
                    result = intake.handle(routes[path], payload)
            except (ValueError, BadEvent) as exc:
                return self._reply(400, {"error": scrub(str(exc))[:200]})
            except Exception as exc:  # noqa: BLE001
                intake.say(f"unexpected error on {path}: {type(exc).__name__}")
                return self._reply(500, {"error": "intake failed"})
            self._reply(200, result)

    return Handler


def build_runtime(config: Config, db=None, **channel_overrides) -> Intake:
    """Everything wired from a Config. Page test and the weekly summary use this too."""
    db = db or Database(config.dsn_file)
    channels = build_channels(config.secret_dir, config.state_dir, **channel_overrides)
    return Intake(config, db, channels, ChannelStore(db, config.cache_path), Spool(config.spool_dir))


def replay_loop(intake: Intake, stop: threading.Event) -> None:
    while not stop.wait(intake.config.replay_interval):
        try:
            if intake.spool.pending():
                intake.replay()
        except Exception as exc:  # noqa: BLE001
            intake.say(f"spool replay failed: {type(exc).__name__}")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s aegis-intake %(message)s", stream=sys.stderr)
    intake = build_runtime(Config.from_env())
    intake.store.refresh()
    stop = threading.Event()
    threading.Thread(target=replay_loop, args=(intake, stop), daemon=True).start()
    server = ThreadingHTTPServer((intake.config.bind, intake.config.port), make_handler(intake))
    server.daemon_threads = True
    intake.say(f"listening on {intake.config.bind}:{intake.config.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
