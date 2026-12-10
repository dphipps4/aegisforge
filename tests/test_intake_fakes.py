"""Stand-ins for the intake tests: HTTP receivers, a fake database, a fake SMTP server, a wired runtime.

No Docker, no network beyond loopback, no Postgres. Not a test file in itself (it holds no tests); the
name keeps it beside the tests that use it.
"""
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "intake"))

from aegis_db import DatabaseDown  # noqa: E402
from aegis_intake import Config, build_runtime  # noqa: E402

NTFY_TOKEN = "ntfy-token-AAAA1111BBBB"
SLACK_SECRET = "SLACKPATHSECRET0123456789"
BS_TOKEN = "betterstack-token-CCCC2222"
INTAKE_TOKEN = "intake-shared-DDDD3333"
SMTP_PASSWORD = "smtp-password-EEEE4444"
ALL_SECRETS = [NTFY_TOKEN, SLACK_SECRET, BS_TOKEN, INTAKE_TOKEN, SMTP_PASSWORD]


class Receiver:
    """An HTTP server on a free loopback port that records every request and answers by `respond`."""

    def __init__(self, respond=None):
        self.requests = []
        self.respond = respond or (lambda req: (200, {"data": {"id": "1"}}))
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                req = {"path": self.path, "headers": dict(self.headers), "body": body.decode(errors="replace")}
                outer.requests.append(req)
                status, answer = outer.respond(req)
                data = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeDB:
    """The same surface as aegis_db.Database. `down` makes every call raise DatabaseDown."""

    def __init__(self, channels=None):
        self.down = False
        self.alerts = {}
        self.order = []
        self.tests = {}
        self.drills = []
        self.rows = channels if channels is not None else default_channels()

    def _check(self):
        if self.down:
            raise DatabaseDown("fake outage")

    def channels(self):
        self._check()
        return [dict(r) for r in self.rows]

    def insert_alert(self, row):
        self._check()
        if row["id"] not in self.alerts:  # ON CONFLICT (id) DO NOTHING
            self.alerts[row["id"]] = row
            self.order.append(row["id"])

    def mark_test(self, name, ok):
        self._check()
        self.tests[name] = ok

    def insert_drill_result(self, kind, passed, seconds, stages, note):
        self._check()
        self.drills.append({"kind": kind, "passed": passed, "stages": stages, "note": note})

    def weekly_counts(self, since):
        self._check()
        return [{"detector": "wazuh", "category": "syslog", "alerts": 3, "told": 1}]


def default_channels(**enabled):
    rows = [
        {"name": "ntfy", "enabled": True, "min_level": 10, "ladder_only": False, "settings": {"topic": "alerts", "urgent_level": 12}},
        {"name": "slack", "enabled": True, "min_level": 10, "ladder_only": False, "settings": {"weekly_summary": True}},
        {"name": "betterstack", "enabled": True, "min_level": 10, "ladder_only": False,
         "settings": {"cooldown_seconds": 900, "call_on_ladder": True}},
        {"name": "email", "enabled": True, "min_level": 12, "ladder_only": True, "settings": {}},
    ]
    for row in rows:
        row["enabled"] = enabled.get(row["name"], row["enabled"])
    return rows


class FakeSMTP:
    """Records what a real SMTP client would be asked to do, in order."""
    sessions = []

    def __init__(self, host, port, timeout=None):
        self.calls = []
        FakeSMTP.sessions.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.calls.append(("starttls", context))

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, mail):
        self.calls.append(("send", str(mail)))


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def write_secret(folder: Path, name: str, **pairs):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text("".join(f"{k}={v}\n" for k, v in pairs.items()))


def runtime(tmp_path, db=None, ntfy=None, slack=None, betterstack=None, email=True, clock=None, **kw):
    """An Intake wired to stand-in receivers. A receiver left as None means that channel has no secret."""
    secrets = tmp_path / "run" / "channels"
    if ntfy:
        write_secret(secrets, "ntfy", url=ntfy.url, token=NTFY_TOKEN)
    if slack:
        write_secret(secrets, "slack", webhook=f"{slack.url}/hooks/{SLACK_SECRET}")
    if betterstack:
        write_secret(secrets, "betterstack", token=BS_TOKEN, incidents_url=betterstack.url, requester_email="oncall@example.com")
    if email:
        write_secret(secrets, "email", host="mail.example.com", port=587, user="mailer", password=SMTP_PASSWORD,
                     **{"from": "aegis@example.com", "to": "oncall@example.com"})
    (tmp_path / "run" / "intake-token").write_text(INTAKE_TOKEN + "\n")
    config = Config(token_file=tmp_path / "run" / "intake-token", secret_dir=secrets,
                    dsn_file=tmp_path / "run" / "dsn", roles_file=tmp_path / "roles.json",
                    state_dir=tmp_path / "state", spool_dir=tmp_path / "spool", cache_path=tmp_path / "channels.json",
                    deadline=10, **kw)
    db = db or FakeDB()
    FakeSMTP.sessions = []
    intake = build_runtime(config, db=db, betterstack={"clock": clock or Clock()}, email={"smtp_factory": FakeSMTP})
    intake.store.background = False
    intake.store.refresh()
    return intake


def wazuh(level=12, rule="5712", log="sshd: Failed password for root", agent="data"):
    return {"rule": {"id": rule, "level": level, "description": "sshd brute force", "groups": ["syslog", "sshd"]},
            "agent": {"name": agent}, "full_log": log}
