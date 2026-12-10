"""The demonstration product: a public notes board, small on purpose.

It reads and writes Postgres, so the Read-only rung is visible to any visitor as "Saving is paused",
and its front page shows a live count of attacks blocked this month. This is "a server anyone may
attack, live".

The password comes from Vault at start, exactly as docs/add-to-your-product.md describes: role_id and
secret_id files, an AppRole login, then database/static-creds/<role>. PGPASSWORD is a fallback for
local development ONLY.
"""
from __future__ import annotations

import html
import json
import os
import ssl
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

PER_PAGE = 20
MAX_NOTE = 280
PAUSED = "Saving is paused. You can still read everything."


def escape(text: str) -> str:
    return html.escape(text, quote=True)


def clean_note(raw: str) -> str | None:
    """A note, trimmed and length-limited, or None when there is nothing to save."""
    text = " ".join(raw.split())[:MAX_NOTE]
    return text or None


def paginate(total: int, page: int, per_page: int = PER_PAGE) -> dict:
    pages = max(1, -(-total // per_page))
    page = min(max(1, page), pages)
    return {"page": page, "pages": pages, "offset": (page - 1) * per_page, "limit": per_page}


def render(notes, info, blocked, banner=None) -> str:
    items = "".join(f'<li><p>{escape(n[0])}</p><small>{escape(str(n[1]))}</small></li>' for n in notes) or "<li>No notes yet.</li>"
    shown = "&mdash;" if blocked is None else escape(str(blocked))
    nav = ""
    if info["page"] > 1:
        nav += f'<a href="/?page={info["page"] - 1}">Newer</a> '
    if info["page"] < info["pages"]:
        nav += f'<a href="/?page={info["page"] + 1}">Older</a>'
    alert = f'<p class="paused" role="status">{escape(banner)}</p>' if banner else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Notes</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist:wght@400;600&display=swap">
<style>body{{margin:0;background:#fff;color:#0f2a4a;font:16px/1.5 Geist,system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:40rem;margin:0 auto;padding:2rem 1rem}}h1{{margin:0 0 .25rem}}a{{color:#0a60ff}}
.count{{border:1px solid #0a60ff;border-radius:.5rem;padding:.75rem 1rem;margin:1rem 0}}.count b{{color:#0a60ff;font-size:1.5rem}}
.paused{{background:#eef4ff;border-left:4px solid #0a60ff;padding:.75rem 1rem}}ul{{list-style:none;padding:0}}
li{{border-bottom:1px solid #dbe4f0;padding:.5rem 0}}li p{{margin:0}}small{{color:#5b6f88}}
textarea{{width:100%;box-sizing:border-box;font:inherit;border:1px solid #9db4d1;border-radius:.5rem;padding:.5rem}}
button{{background:#0a60ff;color:#fff;border:0;border-radius:.5rem;padding:.5rem 1rem;font:inherit;cursor:pointer}}</style></head><body><main>
<h1>Notes</h1><p>A public board. Be kind; this server is attacked on purpose.</p>
<div class="count"><b id="blocked">{shown}</b> attacks blocked this month</div>{alert}
<form method="post" action="/notes"><label for="t">Leave a note ({MAX_NOTE} characters)</label>
<textarea id="t" name="text" maxlength="{MAX_NOTE}" rows="3" required></textarea><p><button>Add note</button></p></form>
<ul>{items}</ul><p>{nav} Page {info["page"]} of {info["pages"]}</p></main>
<script>setInterval(()=>fetch('/blocked.json').then(r=>r.json()).then(j=>{{if(j.blocked!==null)document.getElementById('blocked').textContent=j.blocked}}).catch(()=>{{}}),10000)</script>
</body></html>"""


def page_response(db, page: int, status: int = 200, banner: str | None = None):
    info = paginate(db.count_notes(), page)
    try:
        blocked = db.blocked_this_month()
    except Exception:  # the count is decoration: a missing view must never take the page down
        blocked = None
    return status, "text/html; charset=utf-8", render(db.notes(info["limit"], info["offset"]), info, blocked, banner)


def handle(method: str, path: str, body: bytes, db):
    """One request in, (status, content type, body) out. Pure apart from `db`, so it is tested with a fake."""
    route, _, query = path.partition("?")
    if method == "GET" and route == "/":
        try:
            page = int(parse_qs(query).get("page", ["1"])[0])
        except ValueError:
            page = 1
        return page_response(db, page)
    if method == "GET" and route == "/blocked.json":
        try:
            blocked = db.blocked_this_month()
        except Exception:
            blocked = None
        return 200, "application/json", json.dumps({"blocked": blocked})
    if method == "GET" and route == "/healthz":
        return 200, "text/plain", "ok"
    if method == "POST" and route == "/notes":
        note = clean_note(parse_qs(body.decode("utf-8", "replace")).get("text", [""])[0])
        if note is None:
            return page_response(db, 1, 400, "A note needs some words.")
        try:
            db.add_note(note)
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "42501":  # the Read-only rung: the login may only read
                return page_response(db, 1, 503, PAUSED)
            return page_response(db, 1, 500, "Something went wrong. Please try again.")
        return 303, "text/plain", "/"
    return 404, "text/plain", "not found"


def vault_login(env=os.environ):
    """(user, password) from Vault by AppRole, as docs/add-to-your-product.md describes."""
    folder = Path(env.get("VAULT_CREDENTIAL_DIR", "/run/aegisforge/vault/svc_app"))
    addr = env["VAULT_ADDR"].rstrip("/")
    context = ssl.create_default_context(cafile=env.get("VAULT_CACERT"))

    def call(url, data=None, token=None):
        headers = {"X-Vault-Token": token} if token else {}
        request = urllib.request.Request(addr + url, data=json.dumps(data).encode() if data else None, headers=headers)
        with urllib.request.urlopen(request, timeout=10, context=context) as reply:
            return json.load(reply)

    token = call("/v1/auth/approle/login", {"role_id": (folder / "role_id").read_text().strip(),
                                            "secret_id": (folder / "secret_id").read_text().strip()})["auth"]["client_token"]
    data = call("/v1/database/static-creds/" + env.get("VAULT_DB_ROLE", "svc_app"), token=token)["data"]
    return data["username"], data["password"]


class PgDb:
    """The real database: one short connection per request, the password re-read after a rotation."""

    def __init__(self, env=os.environ):
        import psycopg  # imported late so the tests need no database driver
        self.psycopg, self.env, self.creds = psycopg, env, None

    def connect(self, fresh=False):
        env = self.env
        if self.creds is None or fresh:
            self.creds = (env.get("DB_USER", "svc_app"), env["PGPASSWORD"]) if env.get("PGPASSWORD") else vault_login(env)
        user, password = self.creds
        return self.psycopg.connect(host=env.get("DB_HOST", "localhost"), port=env.get("DB_PORT", "5432"), dbname=env.get("DB_NAME", "app"),
                                    user=user, password=password, sslmode=env.get("DB_SSLMODE", "require"),
                                    sslrootcert=env.get("DB_SSLROOTCERT") or None, connect_timeout=5, autocommit=True)

    def run(self, sql, args=(), fetch=True):
        try:
            conn = self.connect()
        except self.psycopg.OperationalError:  # most likely a rotated password: ask Vault again, once
            conn = self.connect(fresh=True)
        with conn:
            cur = conn.execute(sql, args)
            return cur.fetchall() if fetch else None

    def notes(self, limit, offset):
        return self.run("SELECT body, to_char(created_at, 'YYYY-MM-DD HH24:MI') FROM public.notes ORDER BY id DESC LIMIT %s OFFSET %s", (limit, offset))

    def count_notes(self):
        return self.run("SELECT count(*) FROM public.notes")[0][0]

    def blocked_this_month(self):
        return self.run("SELECT blocked FROM public.attacks_blocked_this_month")[0][0]

    def add_note(self, body):
        self.run("INSERT INTO public.notes (body) VALUES (%s)", (body,), fetch=False)


def make_handler(db):
    class Handler(BaseHTTPRequestHandler):
        def respond(self, method):
            size = min(int(self.headers.get("Content-Length") or 0), 4096)
            status, kind, body = handle(method, self.path, self.rfile.read(size) if size else b"", db)
            self.send_response(status)
            if status == 303:
                self.send_header("Location", body)
                body = ""
            self.send_header("Content-Type", kind)
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; "
                             "font-src https://fonts.gstatic.com; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self):
            self.respond("GET")

        def do_POST(self):
            self.respond("POST")

        def log_message(self, *args):  # nginx logs requests; this keeps the container's output for real errors
            pass
    return Handler


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), make_handler(PgDb())).serve_forever()
