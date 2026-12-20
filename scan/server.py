"""The scanner: a sealed reader of scripts and rule files. It reports, and it decides nothing.

One small container that runs semgrep over ONE file's text and answers what it found. It holds no
secret, no token and no data volume; its disk is read-only but for one memory-backed scratch folder;
its network has no route out. So a hostile file can do nothing here but be read.

  GET  /healthz  -> 200 {"ok": true, "engine": "semgrep 1.189.0", "rules": "<digest>", "refused": [...]}
  POST /scan     body {"source": "<the text>", "kind": "shell|python|yaml|xml|json|javascript|typescript"} ->
                 200 {"engine", "rules", "findings": [{rule, severity, line, message}], "note": ""}

Which rules: AegisForge's own (scan/rules.yml, built into the image) and the consumer's, from
rules/scan/ in their folder, mounted read-only. A consumer's rule file the engine cannot load is left
out and named in `refused`; the others still read. Nothing in a request names a rule file or an
address, so there is nothing for a request to make the engine fetch.

A failure is DATA, never an error the caller must handle: an unknown kind, a text too large, an engine
that timed out or failed is each a 200 with no findings and a note that says "not read" and why. The
caller must never take "no findings" with a note as "clean". Standard library only. It logs counts,
never text: one line a scan.

  python3 server.py ask KIND    read a file's text on standard input, ask the server in this same
                                container, print its answer. This is how `aegis scan` reaches a
                                container that publishes no port.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("AEGIS_SCAN_PORT", "8490"))
#: The one writable place; in the compose file a memory-backed folder.
SCRATCH = os.environ.get("AEGIS_SCAN_SCRATCH", "/tmp")
#: Rule folders, in order: AegisForge's own, then the consumer's. A folder that is absent is skipped.
RULES_DIRS = [d for d in os.environ.get("AEGIS_SCAN_RULES_DIRS", "/rules:/config/rules/scan").split(":") if d]
#: The engine is stopped after this long. A caller waits a little longer than this.
SCAN_SECONDS = float(os.environ.get("AEGIS_SCAN_SECONDS", "55"))
#: The biggest text read.
SOURCE_MAX = int(os.environ.get("AEGIS_SCAN_SOURCE_MAX", str(512 * 1024)))
#: The kinds it reads, and the file name each is given so the engine knows what it is.
KINDS = {"shell": "file.sh", "python": "file.py", "yaml": "file.yaml", "xml": "file.xml", "json": "file.json",
         "javascript": "file.js", "typescript": "file.ts"}

# One scan at a time: a queued request waits here, and its caller's own limit ends the wait.
_ONE_AT_A_TIME = threading.Lock()
_ID: dict = {}


def engine_env() -> dict:
    home = os.path.join(SCRATCH, "home")
    os.makedirs(home, exist_ok=True)
    return {"PATH": os.environ.get("PATH", ""), "HOME": home, "TMPDIR": SCRATCH, "LANG": "C.UTF-8",
            "SEMGREP_SETTINGS_FILE": os.path.join(home, "settings.yml"),
            "SEMGREP_LOG_FILE": os.path.join(home, "semgrep.log"),
            "SEMGREP_VERSION_CACHE_PATH": os.path.join(home, "version-cache"),
            "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}


def rule_files(dirs: list[str] | None = None) -> list[str]:
    out: list[str] = []
    for base in RULES_DIRS if dirs is None else dirs:
        if not os.path.isdir(base):
            continue
        for dirpath, _dirs, files in os.walk(base):
            out += [os.path.join(dirpath, f) for f in files if f.endswith((".yaml", ".yml")) and not f.startswith(".")]
    return sorted(out)


def loads(path: str, run=subprocess.run) -> bool:
    """Whether the engine itself accepts this rule file: one scan of a one-line file with it.

    NOT `semgrep --validate`. MEASURED 2026-12-20: in this container, which has no route out,
    --validate waits on the network and never answers, so the server never started listening. A plain
    scan with the same rule file needs no network: 2 s, exit 0 for a good file, exit 7 for a broken one."""
    try:
        with tempfile.TemporaryDirectory(prefix="rule-", dir=SCRATCH) as tmp:
            target = os.path.join(tmp, "file.sh")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("true\n")
            done = run(["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--no-git-ignore",
                        "--config", path, target], capture_output=True, text=True, timeout=60, check=False, env=engine_env())
        return done.returncode == 0 and not (json.loads(done.stdout or "{}").get("errors") or [])
    except Exception:  # noqa: BLE001
        return False


def choose_rules(dirs: list[str] | None = None, check=loads) -> tuple[list[str], list[str]]:
    """(the rule files used, the names of those refused). The first folder is AegisForge's own and is
    used as it is; a file in any later folder is the consumer's and is used only if the engine loads it."""
    dirs = RULES_DIRS if dirs is None else dirs
    used, refused = rule_files(dirs[:1]), []
    for path in rule_files(dirs[1:]):
        (used if check(path) else refused).append(path)
    return used, [os.path.basename(p) for p in refused]


def digest(paths: list[str]) -> str:
    """Of every rule file used (its name, then its bytes), so an answer says which rules read the file."""
    h = hashlib.sha256()
    for path in paths:
        h.update(os.path.basename(path).encode() + b"\0")
        with open(path, "rb") as fh:
            h.update(fh.read() + b"\0")
    return h.hexdigest()


def engine_version() -> str:
    if "engine" not in _ID:
        try:
            done = subprocess.run(["semgrep", "--version"], capture_output=True, text=True, timeout=30, check=False,
                                  env=engine_env())
            _ID["engine"] = "semgrep " + (done.stdout.strip().splitlines() or ["unknown"])[-1]
        except Exception:  # noqa: BLE001
            return "semgrep unknown"
    return _ID["engine"]


def identity() -> dict:
    if "rules" not in _ID:
        _ID["used"], _ID["refused"] = choose_rules()
        _ID["rules"] = digest(_ID["used"])
    return {"engine": engine_version(), "rules": _ID["rules"], "refused": _ID["refused"]}


def not_read(who: dict, why: str) -> dict:
    return {**who, "findings": [], "note": f"not read: {why}"}


def scan(source: str, kind: str) -> dict:
    """The answer for one file's text. Never raises."""
    who = identity()
    if kind not in KINDS:
        return not_read(who, f"unknown kind {str(kind)[:40]!r}; the kinds are {', '.join(sorted(KINDS))}")
    if len(source.encode("utf-8", "replace")) > SOURCE_MAX:
        return not_read(who, f"the file is larger than the scanner reads ({SOURCE_MAX} bytes)")
    if not _ID.get("used"):
        return not_read(who, "the scanner has no rule file")
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--timeout", "20",
           "--no-git-ignore"]
    for path in _ID["used"]:
        cmd += ["--config", path]
    try:
        with tempfile.TemporaryDirectory(prefix="scan-", dir=SCRATCH) as tmp:
            target = os.path.join(tmp, KINDS[kind])
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(source)
            # Its own process group, so a timeout stops semgrep AND the engine it starts.
            proc = subprocess.Popen(cmd + [target], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                    env=engine_env(), start_new_session=True)
            try:
                out, _ = proc.communicate(timeout=SCAN_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
                return not_read(who, f"the engine was stopped after {SCAN_SECONDS:g} s")
            if not (out or "").strip():
                return not_read(who, f"the engine answered nothing (exit {proc.returncode})")
            data = json.loads(out)
    except Exception as exc:  # noqa: BLE001 - a scan that cannot run is a note
        return not_read(who, f"the engine could not read this file ({type(exc).__name__})")
    findings = []
    for r in data.get("results") or []:
        try:
            extra = r.get("extra") or {}
            sev = {"ERROR": "error", "WARNING": "warning"}.get(str(extra.get("severity", "")).upper(), "warning")
            findings.append({"rule": str(r.get("check_id", "")).rsplit(".", 1)[-1], "severity": sev,
                             "line": int((r.get("start") or {}).get("line", 0)),
                             "message": str(extra.get("message", ""))[:200]})
        except Exception:  # noqa: BLE001
            continue
    findings.sort(key=lambda f: (f["line"], f["rule"]))
    # A file the engine only partly parses is not a failure: the findings it made stand.
    return {**who, "findings": findings, "note": ""}


#: Seconds a connection may sit silent before it is closed.
CONNECTION_SECONDS = float(os.environ.get("AEGIS_SCAN_CONNECTION_SECONDS", "30"))
#: Handler threads alive at once; the rest wait in the listen backlog, not in a thread.
MAX_THREADS = int(os.environ.get("AEGIS_SCAN_MAX_THREADS", "8"))


class BoundedServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a fixed number of handler threads: accepting waits for a free one."""
    daemon_threads = True

    def __init__(self, *args, **kwargs) -> None:
        self._slots = threading.BoundedSemaphore(MAX_THREADS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address) -> None:
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    timeout = CONNECTION_SECONDS

    def _send(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send(200, {"ok": True, **identity()})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/scan":
            self._send(404, {"error": "not found"})
            return
        raw_length = (self.headers.get("Content-Length") or "0").strip()
        if not raw_length.isascii() or not raw_length.isdigit():
            self._send(200, not_read(identity(), "the request length was not a size the scanner reads"))
            return
        length = int(raw_length)
        if length > SOURCE_MAX * 8:
            self._send(200, not_read(identity(), "the request is larger than the scanner reads"))
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            source, kind = body.get("source"), body.get("kind")
        except Exception:  # noqa: BLE001
            source, kind = None, None
        if not isinstance(source, str) or not isinstance(kind, str):
            self._send(200, not_read(identity(), "the request held no text and kind"))
            return
        with _ONE_AT_A_TIME:
            t0 = time.monotonic()
            answer = scan(source, kind)
        # Counts only: a file's text is never written here.
        print(f"scan kind={kind if kind in KINDS else 'unknown'} seconds={time.monotonic() - t0:.2f} "
              f"findings={len(answer['findings'])} read={'no' if answer['note'] else 'yes'}", flush=True)
        self._send(200, answer)

    def log_message(self, fmt: str, *args) -> None:  # the default writes the client's address
        return


#: Seconds `ask` waits for a server that has just been started and is not listening yet.
ASK_WAIT = float(os.environ.get("AEGIS_SCAN_ASK_WAIT", "60"))


def ask(kind: str, text: str, port: int = PORT, wait: float | None = None, sleep=time.sleep) -> dict:
    """Ask the server in this container. A server that is still starting (it loads its rules for
    some seconds before it listens) is waited for, so the command typed right after the container was
    started is answered, not turned away. MEASURED 2026-12-20: it listens about 9 s after its start."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}/scan", data=json.dumps({"source": text, "kind": kind}).encode(),
                                     headers={"Content-Type": "application/json"})
    deadline = time.monotonic() + (ASK_WAIT if wait is None else wait)
    while True:
        try:
            with urllib.request.urlopen(request, timeout=SCAN_SECONDS + 10) as response:
                return json.loads(response.read())
        except urllib.error.URLError as error:
            if not isinstance(error.reason, ConnectionRefusedError) or time.monotonic() >= deadline:
                raise
            sleep(1)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["ask"]:
        try:
            print(json.dumps(ask(argv[1] if len(argv) > 1 else "", sys.stdin.read())))
            return 0
        except Exception as exc:  # noqa: BLE001
            print(json.dumps({"findings": [], "note": f"not read: the scanner did not answer ({type(exc).__name__})"}))
            return 2
    os.makedirs(SCRATCH, exist_ok=True)
    who = identity()
    server = BoundedServer(("0.0.0.0", PORT), Handler)  # bound first: a request waits in the backlog
    # One scan of nothing before the first real one: the engine's first run fills its caches and is
    # several times slower than the next, and a caller's limit should never be spent on that.
    warm = scan("true\n", "shell")
    print(f"scanner ready engine={who['engine']} rules={who['rules'][:12]} rule_files={len(_ID['used'])} "
          f"refused={len(who['refused'])} warm={'no' if warm['note'] else 'yes'}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
