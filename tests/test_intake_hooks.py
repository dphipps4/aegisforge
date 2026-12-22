"""The consumer's own hooks: called, signed, when the ladder trips and when it releases."""
import hashlib
import hmac
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_intake_fakes import Receiver, runtime  # noqa: E402

import aegis_hooks  # noqa: E402

SECRET = "a-signing-secret-for-tests"


@pytest.fixture
def product():
    made = Receiver(lambda req: (200, {"ok": True}))
    yield made
    made.close()


@pytest.fixture
def receivers():
    made = {"ntfy": Receiver(), "slack": Receiver(), "betterstack": Receiver()}
    yield made
    for r in made.values():
        r.close()


def folder(tmp_path, product, text=None):
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    (tmp_path / "hook-secret").write_text(SECRET + "\n")
    (config / "hooks.yaml").write_text(text if text is not None else f"""
trip:
  - {{name: revoke-sessions, url: "{product.url}/revoke", secret_file: {tmp_path / "hook-secret"}, timeout: 5}}
  - {{name: freeze-exports, url: "{product.url}/freeze", secret_file: {tmp_path / "hook-secret"}}}
release:
  - {{name: resume, url: "{product.url}/resume", secret_file: {tmp_path / "hook-secret"}}}
""")
    return config


def wired(tmp_path, receivers, config):
    intake = runtime(tmp_path, ntfy=receivers["ntfy"], slack=receivers["slack"], betterstack=receivers["betterstack"])
    intake.config.config_dir = config
    return intake


def test_a_trip_calls_the_trip_hooks_in_order_and_a_release_calls_the_release_hook(tmp_path, product, receivers):
    intake = wired(tmp_path, receivers, folder(tmp_path, product))
    out = intake.handle_ladder({"event": "trip", "server": "data"})
    assert out["hooks"] == {"revoke-sessions": "ok", "freeze-exports": "ok"}
    assert [r["path"] for r in product.requests] == ["/revoke", "/freeze"]
    assert intake.handle_ladder({"event": "auto_release", "server": "data"})["hooks"] == {"resume": "ok"}
    assert product.requests[-1]["path"] == "/resume" and json.loads(product.requests[-1]["body"])["event"] == "release"
    assert "hooks" not in intake.handle_ladder({"event": "hold", "server": "data"}), "a hold calls nothing"
    assert len(product.requests) == 3


def test_the_request_is_signed_so_the_product_can_tell_it_is_ours(tmp_path, product, receivers):
    intake = wired(tmp_path, receivers, folder(tmp_path, product))
    intake.handle_ladder({"event": "trip", "server": "data"})
    request = product.requests[0]
    headers = {k.lower(): v for k, v in request["headers"].items()}
    body = request["body"].encode()
    expected = "sha256=" + hmac.new(SECRET.encode(), headers["x-aegis-timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
    assert headers["x-aegis-signature"] == expected and headers["x-aegis-event"] == "trip"
    assert json.loads(body) == {"event": "trip", "hook": "revoke-sessions", "server": "data", "at": json.loads(body)["at"]}
    assert SECRET not in request["body"] and SECRET not in json.dumps(request["headers"])
    # Any change to the body breaks it.
    assert aegis_hooks.sign(SECRET.encode(), int(headers["x-aegis-timestamp"]), body + b" ") != expected


def test_a_hook_that_fails_is_said_on_every_channel_by_name_and_the_others_still_run(tmp_path, product, receivers):
    product.respond = lambda req: (500, {}) if req["path"] == "/revoke" else (200, {})
    intake = wired(tmp_path, receivers, folder(tmp_path, product))
    out = intake.handle_ladder({"event": "trip", "server": "data"})
    assert out["hooks"] == {"revoke-sessions": "failed: it answered 500", "freeze-exports": "ok"}
    said = json.dumps(receivers["ntfy"].requests[-1])
    assert "A hook did not run on trip" in said and "revoke-sessions" in said and "freeze-exports" not in said
    assert out["channels"]["ntfy"]["status"] == "sent", "the trip itself was told first, whatever the hooks did"


def test_a_hook_whose_product_is_down_or_whose_secret_is_missing_fails_without_raising(tmp_path, product, receivers):
    config = folder(tmp_path, product, f"""
trip:
  - {{name: nobody-home, url: "http://127.0.0.1:9/x", secret_file: {tmp_path / "hook-secret"}, timeout: 2}}
  - {{name: no-secret, url: "{product.url}/x", secret_file: {tmp_path / "absent"}}}
""")
    out = wired(tmp_path, receivers, config).handle_ladder({"event": "trip", "server": "data"})
    assert out["hooks"]["nobody-home"].startswith("failed: ") and out["hooks"]["no-secret"] == "failed: its secret file cannot be read"
    assert not product.requests, "a hook with no secret is never called unsigned"


@pytest.mark.parametrize("text, says", [
    ("trip: [", "cannot be read"),
    ("lockdown: []\n", "holds only the lists trip and release"),
    ("trip:\n  - {name: a, url: 'ftp://x/y', secret_file: /s}\n", "needs a name, an http or https url and secret_file"),
    ("trip:\n  - {name: a, url: 'https://x.example/y', secret_file: /s, secret: hunter2hunter2}\n", "nothing else but timeout"),
])
def test_a_faulty_hooks_file_is_said_and_never_breaks_the_trip(tmp_path, product, receivers, text, says):
    intake = wired(tmp_path, receivers, folder(tmp_path, product, text))
    out = intake.handle_ladder({"event": "trip", "server": "data"})
    assert says in out["hooks"]["hooks.yaml"] and out["channels"]["ntfy"]["status"] == "sent"


def test_with_no_folder_or_no_hooks_file_nothing_is_called_or_said(tmp_path, product, receivers):
    intake = wired(tmp_path, receivers, tmp_path / "absent")
    out = intake.handle_ladder({"event": "trip", "server": "data"})
    assert out["hooks"] == {} and len(receivers["ntfy"].requests) == 1


def test_over_http_the_ladder_is_answered_at_once_and_the_hooks_run_behind_it(tmp_path, product, receivers):
    import threading
    import time
    import urllib.request
    from http.server import ThreadingHTTPServer

    from aegis_intake import make_handler
    from test_intake_fakes import INTAKE_TOKEN
    intake = wired(tmp_path, receivers, folder(tmp_path, product))
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(intake))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # The ladder's old field name is still heard.
        request = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/v1/ladder", method="POST",
                                         data=json.dumps({"action": "trip", "rung": 1, "server": "data", "summary": "x"}).encode(),
                                         headers={"Authorization": f"Bearer {INTAKE_TOKEN}", "Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=10) as answer:
            body = json.loads(answer.read())
        assert body["event"] == "trip" and body["hooks"] == "started"
        deadline = time.time() + 10
        while len(product.requests) < 2 and time.time() < deadline:
            time.sleep(0.05)
        assert [r["path"] for r in product.requests] == ["/revoke", "/freeze"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_example_folders_hooks_are_read_the_same_by_intake_and_by_the_tuning_script():
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    from tune import consumer
    hooks, problems = aegis_hooks.load(root / "examples" / "consumer-folder")
    assert not problems and hooks == {event: consumer.Folder(root / "examples" / "consumer-folder").hooks[event] for event in hooks}
