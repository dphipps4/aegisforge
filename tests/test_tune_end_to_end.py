"""The tuning script against a real throwaway Postgres 16, as the roles it will really use.

One container for the whole module (loaded with schema, roles and the starter set), each test
resets the lessons it touched. Skips cleanly when Docker is absent.
"""
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

import psycopg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tune_support import ROOT, docker_ok  # noqa: E402

from tune import aegis_tune, prove  # noqa: E402

pytestmark = pytest.mark.skipif(not docker_ok(), reason="needs Docker for a throwaway Postgres")
PASSWORD = "throwaway"


@pytest.fixture(scope="module")
def pg():
    name = f"aegis-tune-test-{uuid.uuid4().hex[:8]}"
    started = subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "-e", f"POSTGRES_PASSWORD={PASSWORD}",
                              "-p", "127.0.0.1::5432", "postgres:16-alpine"], capture_output=True, text=True)
    if started.returncode:
        pytest.skip(f"could not start Postgres: {started.stderr.strip()[:120]}")
    try:
        port = subprocess.run(["docker", "port", name, "5432/tcp"], capture_output=True, text=True).stdout.split(":")[-1].strip()
        connect = {"host": "127.0.0.1", "port": port, "user": "postgres", "password": PASSWORD, "dbname": "postgres"}
        conn = None
        for _ in range(60):   # the image starts Postgres twice; wait for the second
            try:
                conn = psycopg.connect(**connect, autocommit=True, connect_timeout=2)
                conn.execute("SELECT 1")
                break
            except psycopg.Error:
                time.sleep(1)
        assert conn is not None, "Postgres did not come up in 60 seconds"
        for sql in ("db/schema.sql", "db/roles.sql", "db/seed_tuning.sql", "db/seed_tuning.sql"):
            conn.execute((ROOT / sql).read_text())
        conn.execute(f"ALTER ROLE svc_tune PASSWORD '{PASSWORD}'")
        conn.execute(f"ALTER ROLE svc_console PASSWORD '{PASSWORD}'")
        yield {**connect, "admin": conn}
        conn.close()
    finally:
        subprocess.run(["docker", "stop", name], capture_output=True)


def as_role(pg, user):
    return psycopg.connect(host=pg["host"], port=pg["port"], user=user, password=PASSWORD, dbname="postgres",
                           autocommit=True)


@pytest.fixture
def env(pg, monkeypatch):
    for key, value in {"PGHOST": pg["host"], "PGPORT": pg["port"], "PGUSER": "svc_tune", "PGPASSWORD": PASSWORD,
                       "PGDATABASE": "postgres"}.items():
        monkeypatch.setenv(key, value)
    admin = pg["admin"]
    admin.execute("DELETE FROM aegis.tuning_run")
    yield pg
    admin.execute("DELETE FROM aegis.tuning_run")
    admin.execute("DELETE FROM aegis.tuning_sample WHERE note LIKE 'test:%'")
    for table in ("falco_tuning", "crowdsec_tuning", "wazuh_tuning"):
        admin.execute(f"DELETE FROM aegis.{table} WHERE origin = 'console'")
    admin.execute("UPDATE aegis.wazuh_tuning SET enabled = true WHERE floor")


def ask(pg, preview=False):
    with as_role(pg, "svc_console") as console:
        return console.execute("INSERT INTO aegis.tuning_run (asked_by, preview) VALUES ('tester', %s) RETURNING id",
                               (preview,)).fetchone()[0]


def run_row(pg, run_id):
    cols = ("state", "files", "checks", "error", "changes", "started_at", "finished_at", "preview")
    return dict(zip(cols, pg["admin"].execute(f"SELECT {', '.join(cols)} FROM aegis.tuning_run WHERE id = %s",
                                              (run_id,)).fetchone()))


def tune(args, tmp_path):
    return aegis_tune.main(args + ["--install-dir", str(tmp_path / "out")])


def installed_files(tmp_path):
    out = tmp_path / "out"
    return sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()) if out.exists() else []


def add_falco_lesson(pg, slug, match, ours, neighbor, kind="quiet", title="A test lesson"):
    admin = pg["admin"]
    tid = admin.execute("INSERT INTO aegis.falco_tuning (slug, title, kind, match, action, reason, origin, created_by) "
                        "VALUES (%s, %s, %s, %s::jsonb, '{\"do\": \"quiet\"}', 'test', 'console', 'tester') RETURNING id",
                        (slug, title, kind, json.dumps(match))).fetchone()[0]
    for sample_kind, event in (("ours", ours), ("neighbor", neighbor)):
        admin.execute("INSERT INTO aegis.tuning_sample (detector, tuning_id, kind, line, expect, note) "
                      "VALUES ('falco', %s, %s, %s, '{}', 'test: sample')", (tid, sample_kind, json.dumps(event)))


def test_the_seed_loads_twice_and_every_quiet_lesson_has_both_samples(pg):
    admin = pg["admin"]
    counts = admin.execute("SELECT (SELECT count(*) FROM aegis.falco_tuning), (SELECT count(*) FROM aegis.crowdsec_tuning),"
                           " (SELECT count(*) FROM aegis.wazuh_tuning), (SELECT count(*) FROM aegis.tuning_sample)").fetchone()
    assert counts[:3] == (8, 6, 26) and counts[3] == 95
    short = admin.execute(
        "SELECT t.slug FROM (SELECT 'falco', id, slug, kind FROM aegis.falco_tuning UNION ALL "
        "SELECT 'crowdsec', id, slug, kind FROM aegis.crowdsec_tuning UNION ALL "
        "SELECT 'wazuh', id, slug, kind FROM aegis.wazuh_tuning) AS t WHERE t.kind IN ('quiet', 'trust') AND "
        "(SELECT count(DISTINCT s.kind) FROM aegis.tuning_sample s WHERE s.tuning_id = t.id) < 2").fetchall()
    assert short == []
    assert admin.execute("SELECT count(*) FROM aegis.wazuh_tuning WHERE floor").fetchone()[0] == 2


def test_a_good_run_reaches_installed_and_writes_the_files(env, tmp_path):
    run_id = ask(env)
    assert tune(["--once", "--no-docker", "--allow-unproven"], tmp_path) == 0
    row = run_row(env, run_id)
    assert row["state"] == "installed" and row["error"] == "" and row["started_at"] and row["finished_at"]
    assert "wazuh/local_rules.xml" in installed_files(tmp_path) and len(row["files"]) == len(installed_files(tmp_path))
    assert all(len(sha) == 64 for sha in row["files"].values())
    names = {c["name"]: c for c in row["checks"]}
    assert names["floor:no-address-matches"]["ok"] is True and names["install"]["ok"] is True
    assert names["wazuh.logtest"]["ok"] is None and names["wazuh.logtest"]["result"] == "could not run"
    assert any(c.get("change") == "added" for c in row["changes"])


def test_a_good_run_with_the_real_detector_tools(env, tmp_path):
    run_id = ask(env)
    assert tune(["--once"], tmp_path) == 0
    row = run_row(env, run_id)
    names = {c["name"]: c for c in row["checks"]}
    assert row["state"] == "installed", row["error"]
    assert names["wazuh.logtest"]["ok"] is True and names["falco.load"]["ok"] is True


def test_the_second_run_changes_nothing_and_says_so(env, tmp_path):
    ask(env)
    tune(["--once", "--no-docker", "--allow-unproven"], tmp_path)
    stamps = {p: (tmp_path / "out" / p).stat().st_mtime_ns for p in installed_files(tmp_path)}
    second = ask(env)
    tune(["--once", "--no-docker", "--allow-unproven"], tmp_path)
    row = run_row(env, second)
    assert row["state"] == "installed"
    assert next(c for c in row["checks"] if c["name"] == "install")["detail"].startswith("0 files written")
    assert {p: (tmp_path / "out" / p).stat().st_mtime_ns for p in installed_files(tmp_path)} == stamps
    assert [c for c in row["changes"] if "file" in c] == []


def test_without_proof_a_run_does_not_install_unless_told_to(env, tmp_path):
    run_id = ask(env)
    assert tune(["--once", "--no-docker"], tmp_path) == 1
    row = run_row(env, run_id)
    assert row["state"] == "failed" and "could not run" in row["error"] and installed_files(tmp_path) == []


def test_a_lesson_that_would_hide_its_own_neighbor_fails_and_writes_nothing(env, tmp_path):
    shell = {"container.name": "web-app", "proc.name": "sh", "proc.pname": "runc"}
    add_falco_lesson(env, "hide-the-shell", {"rule": "Run shell untrusted", "container": "web-app"}, shell,
                     {"container.name": "web-app", "proc.name": "bash", "proc.pname": "sshd"})
    run_id = ask(env)
    assert tune(["--once", "--no-docker", "--allow-unproven"], tmp_path) == 1
    row = run_row(env, run_id)
    assert row["state"] == "failed" and installed_files(tmp_path) == []
    bad = next(c for c in row["checks"] if c["name"] == "falco.samples")
    assert bad["ok"] is False and "hide-the-shell" in bad["detail"] and "would hide it" in bad["detail"]
    assert "nothing installed" in row["error"]


def test_a_floor_breaking_lesson_is_refused_and_writes_nothing(env, tmp_path):
    env["admin"].execute("INSERT INTO aegis.crowdsec_tuning (slug, title, kind, match, action, reason, origin, created_by) "
                         "VALUES ('by-address', 'Trust one address', 'trust', '{\"path\": \"/x\", \"source_ip\": \"192.0.2.1\"}', "
                         "'{\"do\": \"trust\"}', 'test', 'console', 'tester')")
    run_id = ask(env)
    assert tune(["--once", "--no-docker", "--allow-unproven"], tmp_path) == 1
    row = run_row(env, run_id)
    assert row["state"] == "refused" and installed_files(tmp_path) == []
    assert "Nothing is quieted by address" in row["error"]
    # a refused run proves nothing and runs no proof
    assert not any(c["name"].startswith(("wazuh.", "falco.")) for c in row["checks"])


def test_a_floor_switched_off_in_the_database_is_refused(env, tmp_path):
    env["admin"].execute("UPDATE aegis.wazuh_tuning SET enabled = false WHERE slug = 'floor-ssh-burst-from-inside-the-network'")
    run_id = ask(env)
    tune(["--once", "--no-docker", "--allow-unproven"], tmp_path)
    row = run_row(env, run_id)
    assert row["state"] == "refused" and "cannot be switched off" in row["error"] and installed_files(tmp_path) == []


def test_a_preview_renders_and_proves_but_installs_nothing(env, tmp_path):
    run_id = ask(env, preview=True)
    assert tune(["--once", "--no-docker", "--allow-unproven"], tmp_path) == 0
    row = run_row(env, run_id)
    assert row["state"] == "installed" and row["preview"] is True and row["files"]
    assert installed_files(tmp_path) == []
    assert next(c for c in row["checks"] if c["name"] == "install")["detail"].startswith("preview")


def test_the_oldest_asked_run_goes_first_and_nothing_asked_is_a_quiet_exit(env, tmp_path):
    assert tune(["--once", "--no-docker", "--allow-unproven"], tmp_path) == 0
    first, second = ask(env), ask(env)
    tune(["--once", "--no-docker", "--allow-unproven"], tmp_path)
    assert run_row(env, first)["state"] == "installed" and run_row(env, second)["state"] == "asked"


def test_the_script_can_only_write_its_own_run_rows(env):
    with as_role(env, "svc_tune") as tuner:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            tuner.execute("UPDATE aegis.wazuh_tuning SET enabled = false")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            tuner.execute("INSERT INTO aegis.tuning_run (asked_by) VALUES ('x')")


def test_render_only_writes_the_files_and_from_sql_prints_the_checks(env, tmp_path, capsys):
    assert aegis_tune.main(["--render-only", str(tmp_path / "r")]) == 0
    assert (tmp_path / "r/falco/aegis_overrides.yaml").is_file()
    capsys.readouterr()
    assert aegis_tune.main(["--from-sql", "--no-docker", "--allow-unproven"]) == 0
    printed = capsys.readouterr().out
    report = json.loads(printed)
    assert report["state"] == "installed" and any(c["name"] == "falco.samples" for c in report["checks"])
    assert env["admin"].execute("SELECT count(*) FROM aegis.tuning_run").fetchone()[0] == 0


def test_the_login_can_come_from_a_file_in_the_secrets_folder(pg, monkeypatch, tmp_path, capsys):
    for key in ("PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AEGIS_TUNE_DSN_FILE", str(tmp_path / "absent"))
    assert aegis_tune.connection_string() == ""
    with pytest.raises(psycopg.OperationalError):          # no file and no variables: nowhere to connect
        aegis_tune.main(["--from-sql", "--no-docker", "--allow-unproven"])
    login = tmp_path / "tune-db"
    login.write_text(f"postgresql://svc_tune:{PASSWORD}@{pg['host']}:{pg['port']}/postgres\n")
    monkeypatch.setenv("AEGIS_TUNE_DSN_FILE", str(login))
    assert aegis_tune.main(["--from-sql", "--no-docker", "--allow-unproven"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "installed"


def test_a_candidate_one_detector_refuses_is_installed_for_none(tmp_path):
    from test_tune_prove import standing_in
    from test_tune_support import seed_lessons
    from tune import install
    refused, _ = standing_in(tmp_path / "a", {"falco": (1, "LOAD_ERR_VALIDATE: no rule by that name")}, names=("falco",))
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live"), detectors=refused)
    assert out["state"] == "failed" and "falco.load" in out["error"] and "no rule by that name" in out["error"]
    assert not (tmp_path / "live").exists(), "a candidate Falco refused was installed, for Wazuh and CrowdSec too"


def test_a_detector_this_host_was_not_asked_to_wait_for_does_not_hold_the_install_back(tmp_path):
    """A product's data server, 2026-12-29: it runs Wazuh and CrowdSec and said so, and every run ended "A
    proof could not run, so nothing was installed: falco.load: could not run: falco was not among the
    detectors asked". The detector not asked is still recorded as could not run, never as a pass; the one
    that WAS asked and stays silent still holds the install back."""
    from test_tune_prove import standing_in
    from test_tune_support import seed_lessons
    from tune import install
    only_falco, _ = standing_in(tmp_path / "a", {"falco": (0, "Ok")}, names=("falco",))
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live"), detectors=only_falco)
    by_name = {c["name"]: c for c in out["checks"]}
    assert out["state"] == "installed", out["error"]
    assert by_name["falco.load"]["ok"] is True
    assert by_name["wazuh.logtest"]["ok"] is None and by_name["wazuh.logtest"]["result"] == "could not run"
    silent, _ = standing_in(tmp_path / "b", {}, names=("falco",), wait=2)
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live2"), detectors=silent)
    assert out["state"] == "failed" and "falco.load" in out["error"] and not (tmp_path / "live2").exists()


def test_a_candidate_no_detector_answered_is_not_installed_unless_told_to(tmp_path):
    from test_tune_prove import standing_in
    from test_tune_support import seed_lessons
    from tune import install
    silent, _ = standing_in(tmp_path / "a", {}, wait=2)
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live"), detectors=silent)
    assert out["state"] == "failed" and "could not run" in out["error"] and not (tmp_path / "live").exists()


def test_with_a_signing_key_a_good_run_publishes_a_signed_manifest_of_what_it_installed(tmp_path):
    from test_tune_support import seed_lessons
    from tune import bundle, install
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "key")], check=True)
    live = tmp_path / "live"
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(live), docker=False, allow_unproven=True,
                                  signing_key=tmp_path / "key")
    assert out["state"] == "installed" and any(c["name"] == "publish" and c["ok"] for c in out["checks"])
    manifest = (live / "manifest.json").read_bytes()
    bundle.verify(manifest, (live / "manifest.json.sig").read_bytes(), (tmp_path / "key.pub").read_text())
    listed = json.loads(manifest)["files"]
    assert set(listed) == set(out["rendered"]) and all((live / p).is_file() for p in listed)
    assert not list(live.glob("*.part"))


def test_when_signing_fails_nothing_is_installed_on_the_core_host_either(tmp_path):
    from test_tune_support import seed_lessons
    from tune import install
    (tmp_path / "key").write_text("not a key\n")
    out = aegis_tune.run_pipeline(seed_lessons(), None, install.LocalDirectory(tmp_path / "live"), docker=False,
                                  allow_unproven=True, signing_key=tmp_path / "key")
    assert out["state"] == "failed" and "could not sign" in out["error"]
    assert not any((tmp_path / "live").rglob("*.yaml")) and not (tmp_path / "live/manifest.json").exists()


def test_the_remote_install_mode_is_gone_and_says_what_replaced_it():
    with pytest.raises(SystemExit, match="no longer pushed over SSH"):
        aegis_tune.make_installer({"install": {"mode": "remote"}}, None)


def test_the_folders_lessons_reach_the_tables_as_the_consumers_and_leave_with_their_file(env, tmp_path):
    import shutil
    from tune import consumer
    shutil.copytree(ROOT / "examples" / "consumer-folder", tmp_path / "config")
    admin = env["admin"]
    count = lambda: admin.execute("SELECT (SELECT count(*) FROM aegis.falco_tuning WHERE origin = 'consumer'), "
                                  "(SELECT count(*) FROM aegis.crowdsec_tuning WHERE origin = 'consumer')").fetchone()
    run_id = ask(env)
    assert tune(["--once", "--no-docker", "--allow-unproven", "--config", str(tmp_path / "config")], tmp_path) == 0
    row = run_row(env, run_id)
    assert row["state"] == "installed" and count() == (1, 1)
    assert "falco/consumer_product.yaml" in installed_files(tmp_path)
    samples = admin.execute("SELECT count(*) FROM aegis.tuning_sample s JOIN aegis.falco_tuning f ON f.id = s.tuning_id "
                            "WHERE f.slug = 'report-job-reads-the-password-file'").fetchone()[0]
    assert samples == 2
    try:
        # The file is removed from the folder: its lesson, its samples and its rendered rule go too.
        (tmp_path / "config/lessons/containers.yaml").rename(tmp_path / "containers.yaml.gone")
        (tmp_path / "config/samples/containers.json").write_text(
            '[{"rule_file": "product.xml", "line": "x", "expect": {"rule": "102001", "level": 8}}]')
        (tmp_path / "config/rules/falco/product.yaml").rename(tmp_path / "product.yaml.gone")
        ask(env)
        assert tune(["--once", "--no-docker", "--allow-unproven", "--config", str(tmp_path / "config")], tmp_path) == 0
        assert count() == (0, 1) and "falco/consumer_product.yaml" not in installed_files(tmp_path)
        # A malformed folder changes nothing in the tables and the run is refused.
        (tmp_path / "config/lessons/web.yaml").write_text("- {detector: crowdsec, slug: x1, title: T, kind: trust}\n")
        refused = ask(env)
        assert tune(["--once", "--no-docker", "--allow-unproven", "--config", str(tmp_path / "config")], tmp_path) == 1
        assert run_row(env, refused)["state"] == "refused" and count() == (0, 1)
    finally:
        for table in ("falco_tuning", "crowdsec_tuning", "wazuh_tuning"):
            admin.execute(f"DELETE FROM aegis.tuning_sample WHERE tuning_id IN (SELECT id FROM aegis.{table} WHERE origin = 'consumer')")
            admin.execute(f"DELETE FROM aegis.{table} WHERE origin = 'consumer'")


def test_the_script_can_write_a_consumers_lesson_only_through_the_function_and_never_anothers(env):
    admin = env["admin"]
    starter = admin.execute("SELECT slug, title FROM aegis.falco_tuning WHERE origin = 'starter' LIMIT 1").fetchone()
    lesson = {"slug": starter[0], "title": "Taken over", "kind": "quiet", "match": {}, "action": {}, "reason": "r", "samples": []}
    with as_role(env, "svc_tune") as tuner:
        answer = tuner.execute("SELECT aegis.sync_consumer_lessons('falco', %s::jsonb)", (json.dumps([lesson]),)).fetchone()[0]
        assert answer["refused"] == [starter[0]] and answer["written"] == 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            tuner.execute("INSERT INTO aegis.falco_tuning (slug, title, kind, reason, created_by) VALUES ('x', 'x', 'quiet', 'r', 'x')")
    assert admin.execute("SELECT title FROM aegis.falco_tuning WHERE slug = %s", (starter[0],)).fetchone()[0] == starter[1]
    with as_role(env, "svc_console") as console:      # the function is the tuning script's alone
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            console.execute("SELECT aegis.sync_consumer_lessons('falco', '[]'::jsonb)")


def test_an_emptied_folder_removes_the_consumers_lessons_and_no_folder_leaves_them(env, tmp_path):
    import shutil
    shutil.copytree(ROOT / "examples" / "consumer-folder", tmp_path / "config")
    admin = env["admin"]
    count = lambda: admin.execute("SELECT count(*) FROM aegis.falco_tuning WHERE origin = 'consumer'").fetchone()[0]
    try:
        ask(env)
        assert tune(["--once", "--no-docker", "--allow-unproven", "--config", str(tmp_path / "config")], tmp_path) == 0 and count() == 1
        ask(env)        # no folder named: the tables are left as they are
        assert tune(["--once", "--no-docker", "--allow-unproven"], tmp_path) == 0 and count() == 1
        (tmp_path / "empty").mkdir()
        ask(env)
        assert tune(["--once", "--no-docker", "--allow-unproven", "--config", str(tmp_path / "empty")], tmp_path) == 0 and count() == 0
    finally:
        for table in ("falco_tuning", "crowdsec_tuning", "wazuh_tuning"):
            admin.execute(f"DELETE FROM aegis.tuning_sample WHERE tuning_id IN (SELECT id FROM aegis.{table} WHERE origin = 'consumer')")
            admin.execute(f"DELETE FROM aegis.{table} WHERE origin = 'consumer'")
