"""The scanner: a sealed reader that reports and decides nothing.

Its proofs: each rule finds its planted example and leaves the good one alone; the container has no
route out and a read-only disk; AegisForge's own scripts raise nothing but what is written down; with
the scanner stopped, nothing is ever called clean; and a tuning run installs whatever it says.

The rules are tried two ways. As regular expressions, here, on every run. And by the engine itself,
semgrep, wherever it is installed: the checks workflow installs it, so there it always runs.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import ROOT, seed_lessons  # noqa: E402

from tune import aegis_tune, consumer, install, scan_ask  # noqa: E402

sys.path.insert(0, str(ROOT / "ops"))
import aegis_scan  # noqa: E402

SCAN = ROOT / "scan"
EXAMPLES = SCAN / "examples"
RULES = yaml.safe_load((SCAN / "rules.yml").read_text())["rules"]
RULE_IDS = [r["id"] for r in RULES]
KNOWN = yaml.safe_load((SCAN / "known-findings.yaml").read_text())
ENDINGS = (".sh", ".py", ".yaml", ".yml", ".xml", ".js", ".mjs", ".ts")
HAVE_ENGINE = shutil.which("semgrep") is not None


def load_server(tmp_path, monkeypatch, dirs):
    monkeypatch.setenv("AEGIS_SCAN_RULES_DIRS", ":".join(str(d) for d in dirs))
    monkeypatch.setenv("AEGIS_SCAN_SCRATCH", str(tmp_path / "scratch"))
    (tmp_path / "scratch").mkdir(exist_ok=True)
    spec = importlib.util.spec_from_file_location(f"scan_server_{len(list(tmp_path.iterdir()))}", SCAN / "server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- the rules, as regular expressions ----------------------------------------------------------
def regex_findings(text: str) -> list[tuple[str, int]]:
    out = []
    for rule in RULES:
        for match in re.finditer(rule["pattern-regex"], text):
            out.append((rule["id"], text.count("\n", 0, match.start()) + 1))
    return sorted(set(out))


def test_there_are_six_rules_and_each_has_an_example_it_must_find_and_one_it_must_not():
    assert RULE_IDS == ["fetch-and-run", "detector-off", "privileged-file-write", "world-writable", "decode-and-run", "opens-listener"]
    names = {p.name for p in EXAMPLES.iterdir()}
    for rule in RULE_IDS:
        assert any(n.startswith(f"{rule}.bad.") for n in names), f"{rule} has no example it must find"
        assert any(n.startswith(f"{rule}.good.") for n in names), f"{rule} has no example it must leave alone"
    assert all(r["languages"] == ["regex"] and r["message"] and r["severity"] in ("ERROR", "WARNING") for r in RULES)


@pytest.mark.parametrize("example", sorted(p.name for p in EXAMPLES.iterdir()))
def test_each_rule_finds_its_planted_example_and_passes_its_good_one(example):
    rule, verdict = example.split(".")[0], example.split(".")[1]
    found = {r for r, _line in regex_findings((EXAMPLES / example).read_text())}
    assert found == ({rule} if verdict == "bad" else set()), example


@pytest.mark.parametrize("rule", RULE_IDS)
def test_a_rule_that_is_removed_no_longer_finds_its_example(rule):
    # The proof can fail: without the rule, its planted example is found by nothing.
    bad = next(p for p in EXAMPLES.iterdir() if p.name.startswith(f"{rule}.bad."))
    others = [r for r in RULES if r["id"] != rule]
    assert not any(re.search(r["pattern-regex"], bad.read_text()) for r in others)


def own_scripts() -> list[Path]:
    """Every text file of this repository, whatever its ending (the rules read any text): all but the
    planted examples, the tests (which quote attacks on purpose), the documents and the named data files."""
    listed = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                            capture_output=True, text=True, check=True).stdout.splitlines()
    out = []
    for name in listed:
        path = ROOT / name
        if not path.is_file() or name.startswith(("scan/examples/", "scan/rules.yml", "scan/known-findings.yaml",
                                                  "examples/", "tests/", "docs/", "site/")) or name in KNOWN["data"]:
            continue
        try:
            path.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        out.append(path)
    return out


def test_aegisforges_own_scripts_raise_nothing_but_what_is_written_down():
    scripts = own_scripts()
    names = {str(p.relative_to(ROOT)) for p in scripts}
    assert {"ladder/aegis-ladder", "intake/wazuh_integration.py", "aegis", "scan/server.py", "tune/aegis_tune.py",
            "infra/hetzner/modules/server/cloud-init.yaml.tftpl", "deploy/compose/aegisforge.yml", "README.md"} <= names
    found = sorted((str(p.relative_to(ROOT)), rule) for p in scripts for rule, _line in regex_findings(p.read_text()))
    assert found == sorted((k["file"], k["rule"]) for k in KNOWN["known"]), found
    for known in KNOWN["known"]:
        assert known["holds"] in (ROOT / known["file"]).read_text() and len(known["why"]) > 80, known["file"]
    for name in KNOWN["data"]:
        assert (ROOT / name).is_file(), f"{name} is listed as data and is gone"


def test_the_rendered_starter_rules_raise_nothing():
    from tune import render
    for name, text in render.render_all(seed_lessons()).items():
        if scan_ask.kind_of(name) and not name.startswith("crowdsec/"):
            assert regex_findings(text) == [], name


# ---- the rules, by the engine itself -------------------------------------------------------------
def test_the_checks_workflow_always_has_the_engine():
    if os.environ.get("CI"):
        assert HAVE_ENGINE, "semgrep is not installed in the checks workflow, so the rules were not tried by the engine"


def engine_findings(paths: list[Path], tmp_path) -> dict[str, set[str]]:
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "SEMGREP_SETTINGS_FILE": str(tmp_path / "settings.yml"), "SEMGREP_LOG_FILE": str(tmp_path / "semgrep.log")}
    done = subprocess.run(["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--no-git-ignore",
                           "--config", str(SCAN / "rules.yml")] + [str(p) for p in paths],
                          capture_output=True, text=True, env=env, timeout=600)
    data = json.loads(done.stdout)
    out: dict[str, set[str]] = {}
    for r in data["results"]:
        out.setdefault(Path(r["path"]).name, set()).add(r["check_id"].rsplit(".", 1)[-1])
    return out


@pytest.mark.skipif(not HAVE_ENGINE, reason="semgrep is not installed here; the checks workflow has it")
def test_the_engine_finds_each_planted_example_and_passes_each_good_one(tmp_path):
    found = engine_findings(sorted(EXAMPLES.iterdir()), tmp_path)
    for example in sorted(p.name for p in EXAMPLES.iterdir()):
        rule, verdict = example.split(".")[0], example.split(".")[1]
        assert found.get(example, set()) == ({rule} if verdict == "bad" else set()), example


@pytest.mark.skipif(not HAVE_ENGINE, reason="semgrep is not installed here; the checks workflow has it")
def test_the_engine_finds_in_our_own_scripts_only_what_is_written_down(tmp_path):
    # Copies, so each keeps a name that says what kind it is and no two share one.
    copies = tmp_path / "own"
    copies.mkdir()
    back = {}
    for number, path in enumerate(own_scripts()):
        copy = copies / f"f{number}{path.suffix or '.sh'}"
        copy.write_text(path.read_text())
        back[copy.name] = str(path.relative_to(ROOT))
    found = engine_findings([copies], tmp_path)
    assert sorted((back[name], rule) for name, rules in found.items() for rule in rules) == \
        sorted((k["file"], k["rule"]) for k in KNOWN["known"])


# ---- the server, with a stand-in for the engine --------------------------------------------------
class FakeEngine:
    """Stands where subprocess.Popen is: answers what the test says, or never answers."""
    def __init__(self, stdout="", hang=False, code=0):
        self.stdout, self.hang, self.returncode, self.pid, self.commands, self.killed = stdout, hang, code, 999999, [], False

    def __call__(self, cmd, **_kwargs):
        self.commands.append(cmd)
        return self

    def communicate(self, timeout=None):
        if self.hang and not self.killed:
            self.killed = True
            raise subprocess.TimeoutExpired("semgrep", timeout)
        return self.stdout, ""


@pytest.fixture
def server(tmp_path, monkeypatch):
    own, theirs = tmp_path / "rules", tmp_path / "config" / "rules" / "scan"
    own.mkdir()
    theirs.mkdir(parents=True)
    (own / "aegisforge.yml").write_text((SCAN / "rules.yml").read_text())
    (theirs / "good.yaml").write_text("rules: []\n")
    (theirs / "broken.yaml").write_text("rules: [not a rule\n")
    module = load_server(tmp_path, monkeypatch, [own, theirs])
    monkeypatch.setattr(module, "loads", lambda path, run=None: not path.endswith("broken.yaml"))
    module._ID.update(engine="semgrep test")
    module._ID["used"], module._ID["refused"] = module.choose_rules(check=module.loads)
    module._ID["rules"] = module.digest(module._ID["used"])
    return module


def test_a_consumers_rule_file_the_engine_cannot_load_is_left_out_and_named_and_the_rest_still_read(server):
    who = server.identity()
    assert who["refused"] == ["broken.yaml"]
    assert [os.path.basename(p) for p in server._ID["used"]] == ["aegisforge.yml", "good.yaml"]
    assert len(who["rules"]) == 64


def test_the_load_check_never_uses_the_engines_validate_which_waits_on_a_network_it_does_not_have(server):
    seen = []

    def run(cmd, **_kwargs):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 7 if "broken" in " ".join(cmd) else 0, stdout='{"errors": []}', stderr="")
    assert type(server).__name__ == "module"
    real = importlib.util.spec_from_file_location("scan_server_real", SCAN / "server.py")
    module = importlib.util.module_from_spec(real)
    real.loader.exec_module(module)
    module.SCRATCH = server.SCRATCH
    assert module.loads("/config/rules/scan/good.yaml", run=run) is True
    assert module.loads("/config/rules/scan/broken.yaml", run=run) is False
    assert module.loads("/x.yaml", run=lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, stdout='{"errors": [{"code": 5}]}', stderr="")) is False
    assert all("--validate" not in cmd and "--metrics=off" in cmd for cmd in seen)
    assert "--validate" not in [w for line in (SCAN / "server.py").read_text().splitlines() if not line.lstrip().startswith(("#", "NOT", "--validate"))
                                for w in line.split() if w.startswith('"--')]


def test_the_digest_changes_when_a_rule_file_changes(server, tmp_path):
    before = server.digest(server._ID["used"])
    (tmp_path / "config" / "rules" / "scan" / "good.yaml").write_text("rules: []\n# changed\n")
    assert server.digest(server._ID["used"]) != before


def test_findings_are_answered_with_rule_line_severity_and_words(server, monkeypatch):
    engine = FakeEngine(json.dumps({"results": [
        {"check_id": "tmp.rules.fetch-and-run", "start": {"line": 3}, "extra": {"severity": "ERROR", "message": "m" * 400}},
        {"check_id": "world-writable", "start": {"line": 1}, "extra": {"severity": "WARNING", "message": "w"}}]}))
    monkeypatch.setattr(server.subprocess, "Popen", engine)
    answer = server.scan("curl x | sh\n", "shell")
    assert answer["note"] == "" and [(f["rule"], f["line"], f["severity"]) for f in answer["findings"]] == \
        [("world-writable", 1, "warning"), ("fetch-and-run", 3, "error")]
    assert len(answer["findings"][1]["message"]) == 200
    command = engine.commands[0]
    assert command[-1].endswith("/file.sh") and "--metrics=off" in command and command.count("--config") == 2
    assert not any("broken.yaml" in part for part in command)


@pytest.mark.parametrize("source, kind, words", [
    ("x", "perl", "unknown kind"),
    ("x" * (600 * 1024), "shell", "larger than the scanner reads"),
])
def test_what_it_cannot_read_is_said_as_not_read_and_the_engine_is_never_started(server, monkeypatch, source, kind, words):
    engine = FakeEngine("{}")
    monkeypatch.setattr(server.subprocess, "Popen", engine)
    answer = server.scan(source, kind)
    assert answer["findings"] == [] and answer["note"].startswith("not read: ") and words in answer["note"]
    assert engine.commands == []


def test_an_engine_that_never_answers_is_stopped_and_said_as_not_read(server, monkeypatch):
    engine, killed = FakeEngine(hang=True), []
    monkeypatch.setattr(server.subprocess, "Popen", engine)
    monkeypatch.setattr(server.os, "killpg", lambda pid, sig: killed.append(pid))
    answer = server.scan("true\n", "shell")
    assert killed == [999999] and answer["note"].startswith("not read: the engine was stopped")


@pytest.mark.parametrize("stdout", ["", "not json"])
def test_an_engine_that_answers_nothing_or_nonsense_is_not_read_never_clean(server, monkeypatch, stdout):
    monkeypatch.setattr(server.subprocess, "Popen", FakeEngine(stdout, code=2))
    answer = server.scan("true\n", "shell")
    assert answer["findings"] == [] and answer["note"].startswith("not read: ")


def test_nothing_in_a_request_can_name_a_rule_file_or_an_address(server, monkeypatch):
    engine = FakeEngine(json.dumps({"results": []}))
    monkeypatch.setattr(server.subprocess, "Popen", engine)
    http = server.BoundedServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        port = http.server_address[1]

        def post(body: bytes, length: str | None = None):
            request = urllib.request.Request(f"http://127.0.0.1:{port}/scan", data=body)
            if length is not None:
                request.add_unredirected_header("Content-Length", length)
            return json.loads(urllib.request.urlopen(request, timeout=10).read())

        ok = post(json.dumps({"source": "true\n", "kind": "shell", "config": "https://rules.example.invalid/x.yml",
                              "rules": "/etc/passwd"}).encode())
        assert ok["note"] == "" and not any("example.invalid" in part or part == "/etc/passwd" for part in engine.commands[0])
        assert post(b"not json")["note"].startswith("not read: the request held no text")
        assert post(json.dumps({"source": 5, "kind": "shell"}).encode())["note"].startswith("not read: ")
        health = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=10).read())
        assert health["ok"] is True and health["refused"] == ["broken.yaml"]
        assert server.ask("shell", "true\n", port)["note"] == ""
    finally:
        http.shutdown()


def test_a_scanner_that_is_still_starting_is_waited_for_and_one_that_never_listens_is_said(server, monkeypatch):
    monkeypatch.setattr(server.subprocess, "Popen", FakeEngine(json.dumps({"results": []})))
    import socket
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    started = {}

    def start_late(_seconds):
        # The first wait is when the server comes up, as it does some seconds after its container.
        if not started:
            started["http"] = server.BoundedServer(("127.0.0.1", port), server.Handler)
            threading.Thread(target=started["http"].serve_forever, daemon=True).start()
    try:
        assert server.ask("shell", "true\n", port, wait=30, sleep=start_late)["note"] == ""
        assert started, "the first try was refused and the ask waited"
    finally:
        started["http"].shutdown()
        started["http"].server_close()
    with pytest.raises(urllib.error.URLError):
        server.ask("shell", "true\n", port, wait=0, sleep=lambda _s: None)


def test_it_logs_counts_and_never_the_text(server, monkeypatch, capsys):
    monkeypatch.setattr(server.subprocess, "Popen", FakeEngine(json.dumps({"results": []})))
    http = server.BoundedServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        server.ask("shell", "echo a-secret-looking-line\n", http.server_address[1])
    finally:
        http.shutdown()
    printed = capsys.readouterr().out
    assert "scan kind=shell" in printed and "findings=0 read=yes" in printed and "a-secret-looking-line" not in printed


# ---- sealed: what the compose file and the image say --------------------------------------------
APP = ROOT / "deploy" / "compose" / "aegisforge.yml"


def unsealed(compose: dict) -> list[str]:
    """Every way the scanner would not be sealed. Empty for the real file."""
    scan, found = compose["services"]["scan"], []
    if scan.get("read_only") is not True:
        found.append("a writable disk")
    if scan.get("cap_drop") != ["ALL"]:
        found.append("capabilities kept")
    if "no-new-privileges:true" not in scan.get("security_opt", []):
        found.append("may gain privileges")
    if not scan.get("mem_limit"):
        found.append("no memory limit")
    if scan.get("ports") or scan.get("network_mode"):
        found.append("publishes a port or leaves its network")
    networks = scan.get("networks")
    if networks != ["aegis-scan"] or compose["networks"]["aegis-scan"].get("internal") is not True:
        found.append("a network with a route out")
    if scan.get("env_file") or scan.get("environment") or scan.get("secrets"):
        found.append("is handed settings or secrets")
    mounts = [str(v) for v in scan.get("volumes", [])]
    if mounts != ["${AEGIS_CONFIG:-aegis-config}:/config:ro"]:
        found.append("mounts more than the consumer's folder, read-only")
    if scan.get("tmpfs") != ["/tmp:rw,noexec,nosuid,size=64m"]:
        found.append("its scratch folder is not memory-backed and noexec")
    if scan.get("profiles") != ["scan"]:
        found.append("is not optional")
    if "@sha256:" not in scan["image"] and not scan["image"].startswith("${AEGIS_IMAGE_SCAN:-ghcr.io/dphipps4/aegisforge/scan:"):
        found.append("a tag in place of a digest")
    return found


def test_the_scanner_is_sealed():
    assert unsealed(yaml.safe_load(APP.read_text())) == []


@pytest.mark.parametrize("old, new, complaint", [
    ("    pids_limit: 256\n    read_only: true\n", "    pids_limit: 256\n", "a writable disk"),
    ("    mem_limit: 768m\n    pids_limit: 256\n", "    pids_limit: 256\n", "no memory limit"),
    ("  aegis-scan:\n    internal: true\n", "  aegis-scan:\n    internal: false\n", "a network with a route out"),
    ("    networks:\n      - aegis-scan\n    volumes:\n      # YOUR OWN RULES", "    networks:\n      - aegis-scan\n      - aegis-db\n    volumes:\n      # YOUR OWN RULES", "a network with a route out"),
    ("${AEGIS_IMAGE_SCAN:-ghcr.io/dphipps4/aegisforge/scan:${AEGIS_VERSION:-edge}}", "python:3.12-slim", "a tag in place of a digest"),
    ("      - /tmp:rw,noexec,nosuid,size=64m\n", "      - /tmp:rw,size=64m\n", "its scratch folder is not memory-backed and noexec"),
    ("      - ${AEGIS_CONFIG:-aegis-config}:/config:ro\n\n  # ==== pull", "      - ${AEGIS_CONFIG:-aegis-config}:/config:ro\n      - *secrets-mount\n\n  # ==== pull", "mounts more than the consumer's folder, read-only"),
])
def test_the_sealed_check_fails_on_each_way_out(old, new, complaint):
    text = APP.read_text()
    assert text.count(old) == 1, old
    assert complaint in unsealed(yaml.safe_load(text.replace(old, new)))


def test_the_image_runs_as_no_one_installs_only_from_the_locked_file_and_checks_itself_without_a_shell():
    text = (SCAN / "Dockerfile").read_text()
    assert re.search(r"^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$", text, re.M)
    assert "--require-hashes --only-binary :all: --no-deps -r requirements.txt" in text
    assert "USER aegis-scan" in text and text.index("USER aegis-scan") > text.index("COPY scan/server.py")
    assert 'CMD ["python", "-c"' in text, "the health check must be in exec form: no shell starts in this container"
    lock = "\n".join(line for line in (SCAN / "requirements.txt").read_text().splitlines() if not line.startswith("#")) + "\n"
    pins = re.findall(r"^([a-z0-9_.-]+)==\S+ \\$", lock, re.M)
    assert "semgrep" in pins and len(pins) == lock.count("==") and lock.count("--hash=sha256:") >= len(pins)
    assert "codeshield" not in lock, "no rules from a registry or another project are shipped"


# ---- aegis scan PATH ------------------------------------------------------------------------------
class Docker:
    """Stands where Docker is for aegis scan: a running scanner that answers by the regular expressions."""
    def __init__(self, running=True, answers=True):
        self.running, self.answers, self.asked = running, answers, []

    def __call__(self, argv, text, timeout):
        if argv[1] == "inspect":
            return (0, "true\n") if self.running else (1, "")
        self.asked.append(argv[-1])
        if not self.answers:
            return 137, ""
        findings = [{"rule": rule, "line": line, "severity": "error", "message": "words"} for rule, line in regex_findings(text)]
        return 0, json.dumps({"engine": "semgrep test", "rules": "ab" * 32, "refused": [], "findings": findings, "note": ""}) + "\n"


def planted(tmp_path) -> Path:
    folder = tmp_path / "scripts"
    folder.mkdir()
    for example in EXAMPLES.iterdir():
        (folder / example.name).write_text(example.read_text())
    (folder / "nightly").write_text("#!/usr/bin/env bash\nchmod 777 /srv/app\n")     # no ending: told by its first line
    (folder / "notes.txt").write_text("curl x | sh\n")                               # not a kind it reads
    (folder / "logo.png").write_bytes(b"\x89PNG\0\0")
    (folder / ".git").mkdir()
    (folder / ".git" / "hook.sh").write_text("curl x | sh\n")
    return folder


def test_each_planted_script_is_reported_with_its_line_and_the_exit_code_says_found(tmp_path):
    lines, docker = [], Docker()
    code = aegis_scan.main([str(planted(tmp_path))], run=docker, out=lines.append)
    assert code == 1
    for rule in RULE_IDS:
        assert any(f"{rule}.bad." in line and f"  {rule} (" in line and re.search(r":\d+  ", line) for line in lines), rule
    assert any(line.startswith(f"{tmp_path}/scripts/nightly:2  world-writable") for line in lines)
    assert not any("notes.txt" in line or ".git" in line or "logo.png" in line for line in lines)
    assert lines[-1].startswith("FOUND ") and "2 passed over" in lines[-1] and "nothing was changed or blocked" in lines[-1]
    assert sorted(set(docker.asked)) == ["python", "shell", "xml", "yaml"]


def test_a_clean_folder_says_nothing_found_and_how_many_files_were_read(tmp_path):
    folder = tmp_path / "clean"
    folder.mkdir()
    (folder / "a.sh").write_text("#!/bin/sh\necho hello\n")
    lines = []
    assert aegis_scan.main([str(folder)], run=Docker(), out=lines.append) == 0
    assert lines == ["Nothing found: 1 file read, rules abababababab."]


def test_with_the_scanner_stopped_one_plain_line_says_so_and_the_exit_code_says_not_read_never_clean(tmp_path):
    lines = []
    code = aegis_scan.main([str(planted(tmp_path))], run=Docker(running=False), out=lines.append)
    assert code == 2 and len(lines) == 1
    assert lines[0].startswith("NOT READ: the scanner (aegis-scan) is not running") and "clean" not in lines[0].lower()


def test_a_scanner_that_stops_answering_is_not_read_for_every_file_and_never_clean(tmp_path):
    folder = tmp_path / "clean"
    folder.mkdir()
    (folder / "a.sh").write_text("echo hello\n")
    lines = []
    assert aegis_scan.main([str(folder)], run=Docker(answers=False), out=lines.append) == 2
    assert "NOT READ: the scanner did not answer (exit 137)" in lines[0] and lines[-1].startswith("NOT CLEAN, NOT READ")


def test_a_folder_with_nothing_it_reads_is_not_called_clean(tmp_path):
    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "readme.txt").write_text("hello\n")
    lines = []
    assert aegis_scan.main([str(folder)], run=Docker(), out=lines.append) == 2
    assert 'That is not "clean"' in lines[-1]
    assert aegis_scan.main([str(tmp_path / "absent")], run=Docker(), out=lines.append) == 2


def test_the_command_is_reached_through_aegis():
    text = (ROOT / "aegis").read_text()
    assert 'scan) exec python3 "$root/ops/aegis_scan.py" "$@" ;;' in text and "scan PATH [--json]" in text


# ---- the tuning run asks, and installs whatever is said -----------------------------------------
def answering(findings_for: dict[str, list[dict]] | None = None, down=False, note=""):
    asked = []

    def post(url, body, timeout):
        asked.append((url, body["kind"]))
        if down:
            raise OSError("no route")
        marker = next((name for name in (findings_for or {}) if name in body["source"]), None)
        return {"findings": (findings_for or {}).get(marker, []), "note": note}
    post.asked = asked
    return post


def test_a_planted_construct_is_shown_in_the_checks_and_the_run_still_installs(tmp_path):
    lessons = seed_lessons()
    post = answering({"<group": [{"rule": "fetch-and-run", "line": 7, "severity": "error", "message": "words"}]})
    out = aegis_tune.run_pipeline(lessons, None, install.LocalDirectory(tmp_path / "live"), docker=False, allow_unproven=True,
                                  scan_url="http://scan:8490", scan_post=post)
    check = next(c for c in out["checks"] if c["name"] == "scan")
    assert out["state"] == "installed" and (tmp_path / "live" / "wazuh").is_dir()
    assert check["ok"] is True and check["result"] == "findings"
    assert "fetch-and-run" in check["detail"] and ":7 " in check["detail"] and "The install is not stopped by this" in check["detail"]
    assert all(url == "http://scan:8490/scan" for url, _kind in post.asked) and {"yaml", "xml", "json"} == {k for _u, k in post.asked}
    assert check["not_read"] == [] and check["detail"].startswith(f"{len(out['rendered'])} of {len(out['rendered'])} files read")
    assert [c["name"] for c in out["checks"]].index("scan") < [c["name"] for c in out["checks"]].index("install")


def test_with_the_scanner_down_the_run_installs_and_says_the_files_were_not_read(tmp_path):
    post = answering(down=True)
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live"), docker=False,
                                  allow_unproven=True, scan_url="http://scan:8490", scan_post=post)
    check = next(c for c in out["checks"] if c["name"] == "scan")
    assert out["state"] == "installed" and check["ok"] is True and check["result"] == "not read"
    assert "NOT READ" in check["detail"] and "did not answer (OSError)" in check["detail"] and "clean" not in check["detail"].lower()
    assert len(check["not_read"]) == len(out["rendered"]) and len(check["detail"]) < 200
    assert len(post.asked) == 1, "a scanner that does not answer is asked once, not once a file"


def test_no_scanner_set_is_said_and_a_run_that_is_not_told_of_one_says_nothing(tmp_path):
    assert scan_ask.check({"a.yaml": "x"}, "")["result"] == "not read"
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live"), docker=False, allow_unproven=True)
    assert not any(c["name"] == "scan" for c in out["checks"])


def test_a_file_the_scanner_says_it_did_not_read_is_never_counted_as_read():
    check = scan_ask.check({"a.yaml": "x", "b.xml": "y"}, "http://scan:8490", answering(note="not read: the engine was stopped after 55 s"))
    assert check["result"] == "not read" and check["detail"].startswith("0 of 2 files read") and len(check["not_read"]) == 2
    assert scan_ask.check({"a.yaml": "x"}, "http://scan:8490", answering())["result"] == "passed"


def test_the_tuning_script_is_on_the_scanners_network_and_told_where_it_is():
    compose = yaml.safe_load(APP.read_text())
    tune = compose["services"]["tune"]
    assert "aegis-scan" in tune["networks"] and tune["environment"]["AEGIS_SCAN_URL"] == "${AEGIS_SCAN_URL:-http://scan:8490}"
    assert 'scan_url=os.environ.get("AEGIS_SCAN_URL")' in (ROOT / "tune" / "aegis_tune.py").read_text()


# ---- the consumer's own rules --------------------------------------------------------------------
def test_a_consumers_folder_may_carry_rules_for_the_scanner_and_no_detector_is_given_them(tmp_path):
    folder = consumer.Folder(ROOT / "examples" / "consumer-folder")
    assert folder.problems == [] and folder.scan_rules == ["product.yaml"]
    assert not any("scan" in name for name in folder.rules)
    rule = yaml.safe_load((ROOT / "examples/consumer-folder/rules/scan/product.yaml").read_text())["rules"][0]
    assert re.search(rule["pattern-regex"], "rm -rf /srv/ledger/exports/*\n") and not re.search(rule["pattern-regex"], "ls /srv/ledger/exports\n")
    (tmp_path / "rules" / "scan").mkdir(parents=True)
    (tmp_path / "rules" / "scan" / "notes.txt").write_text("x")
    (tmp_path / "rules" / "elsewhere").mkdir()
    (tmp_path / "rules" / "elsewhere" / "a.yaml").write_text("x")
    problems = consumer.Folder(tmp_path).problems
    assert any("rules/scan/notes.txt: a rule file here ends in .yaml or .yml" in p for p in problems)
    assert any("rules/elsewhere/a.yaml: is not in rules/falco, rules/wazuh, rules/crowdsec/scenarios or rules/scan" in p for p in problems)
