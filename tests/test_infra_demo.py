"""The demonstration product: escaping, pagination, and the calm answer when saving is paused."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo"))
import app  # noqa: E402


class FakeDb:
    """Stands in for Postgres. `write_error` is raised by add_note, like the Read-only rung does."""

    def __init__(self, notes=(), blocked=7, write_error=None, blocked_error=None):
        self.rows = list(notes)
        self.blocked = blocked
        self.write_error = write_error
        self.blocked_error = blocked_error
        self.added = []

    def count_notes(self):
        return len(self.rows)

    def notes(self, limit, offset):
        return self.rows[offset:offset + limit]

    def blocked_this_month(self):
        if self.blocked_error:
            raise self.blocked_error
        return self.blocked

    def add_note(self, body):
        if self.write_error:
            raise self.write_error
        self.added.append(body)


class PgError(Exception):
    def __init__(self, sqlstate):
        super().__init__("error " + sqlstate)
        self.sqlstate = sqlstate


def post(db, text):
    from urllib.parse import urlencode
    return app.handle("POST", "/notes", urlencode({"text": text}).encode(), db)


def test_escape_turns_markup_into_text():
    assert app.escape('<script>alert("x")</script>') == "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"


def test_a_note_is_escaped_on_the_page_and_never_markup():
    db = FakeDb(notes=[("<img src=x onerror=alert(1)>", "2026-12-09 10:00")])
    status, kind, body = app.handle("GET", "/", b"", db)
    assert status == 200 and kind.startswith("text/html")
    assert "<img src=x" not in body
    assert "&lt;img src=x onerror=alert(1)&gt;" in body


def test_clean_note_trims_collapses_and_limits_the_length():
    assert app.clean_note("  hello \n  world  ") == "hello world"
    assert len(app.clean_note("x" * 1000)) == app.MAX_NOTE
    assert app.clean_note("   \n ") is None


def test_pagination_is_twenty_to_a_page_and_clamps():
    assert app.paginate(0, 1) == {"page": 1, "pages": 1, "offset": 0, "limit": 20}
    assert app.paginate(20, 1)["pages"] == 1
    assert app.paginate(21, 1)["pages"] == 2
    assert app.paginate(45, 3) == {"page": 3, "pages": 3, "offset": 40, "limit": 20}
    assert app.paginate(45, 99)["page"] == 3        # past the end clamps to the last page
    assert app.paginate(45, -4)["page"] == 1        # before the start clamps to the first


def test_the_front_page_shows_twenty_notes_and_a_link_to_the_next_page():
    db = FakeDb(notes=[(f"note {i}", "2026-12-09 10:00") for i in range(45)])
    _, _, first = app.handle("GET", "/", b"", db)
    assert first.count("<li><p>") == 20 and 'href="/?page=2"' in first and "Page 1 of 3" in first
    _, _, last = app.handle("GET", "/?page=3", b"", db)
    assert last.count("<li><p>") == 5 and 'href="/?page=2"' in last and "Older" not in last


def test_a_bad_page_number_is_page_one():
    status, _, body = app.handle("GET", "/?page=abc", b"", FakeDb(notes=[("a", "t")]))
    assert status == 200 and "Page 1 of 1" in body


def test_the_live_count_comes_from_the_database_and_has_a_json_route():
    _, _, body = app.handle("GET", "/", b"", FakeDb(blocked=1234))
    assert "1234" in body
    status, kind, raw = app.handle("GET", "/blocked.json", b"", FakeDb(blocked=1234))
    assert (status, kind, json.loads(raw)) == (200, "application/json", {"blocked": 1234})


def test_a_missing_count_never_takes_the_page_down():
    status, _, body = app.handle("GET", "/", b"", FakeDb(blocked_error=PgError("42P01")))
    assert status == 200 and "&mdash;" in body


def test_adding_a_note_saves_it_and_redirects_to_the_front_page():
    db = FakeDb()
    assert post(db, "  hello  ") == (303, "text/plain", "/")
    assert db.added == ["hello"]


def test_an_empty_note_is_not_saved():
    db = FakeDb()
    status, _, body = post(db, "   ")
    assert status == 400 and db.added == [] and "A note needs some words." in body


def test_when_saving_is_paused_it_says_so_calmly_with_a_503_and_everything_stays_readable():
    db = FakeDb(notes=[("still here", "2026-12-09 10:00")], write_error=PgError("42501"))
    status, kind, body = post(db, "will not be saved")
    assert status == 503 and kind.startswith("text/html")
    assert "Saving is paused. You can still read everything." in body
    assert "still here" in body          # reading works
    assert db.added == []


def test_any_other_write_error_is_a_plain_500_and_not_the_paused_banner():
    status, _, body = post(FakeDb(write_error=PgError("08006")), "x")
    assert status == 500 and "Saving is paused" not in body


def test_unknown_routes_are_404_and_health_is_ok():
    assert app.handle("GET", "/wp-login.php", b"", FakeDb())[0] == 404
    assert app.handle("GET", "/healthz", b"", FakeDb()) == (200, "text/plain", "ok")


def test_vault_login_reads_the_two_files_logs_in_and_reads_the_static_creds(tmp_path, monkeypatch):
    (tmp_path / "role_id").write_text("the-role\n")
    (tmp_path / "secret_id").write_text("the-secret\n")
    calls = []

    class Reply:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *a):
            return json.dumps(self.payload).encode()

    def fake_urlopen(request, timeout=0, context=None):
        calls.append((request.full_url, request.headers.get("X-vault-token"), request.data))
        if request.full_url.endswith("/v1/auth/approle/login"):
            return Reply({"auth": {"client_token": "tok"}})
        return Reply({"data": {"username": "svc_app", "password": "pw"}})

    monkeypatch.setattr(app.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(app.ssl, "create_default_context", lambda cafile=None: None)
    env = {"VAULT_ADDR": "https://vault.example.com:8200/", "VAULT_CREDENTIAL_DIR": str(tmp_path)}
    assert app.vault_login(env) == ("svc_app", "pw")
    assert calls[0][0] == "https://vault.example.com:8200/v1/auth/approle/login"
    assert json.loads(calls[0][2]) == {"role_id": "the-role", "secret_id": "the-secret"}
    assert calls[1][0].endswith("/v1/database/static-creds/svc_app") and calls[1][1] == "tok"
