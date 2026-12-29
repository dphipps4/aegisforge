#!/usr/bin/env python3
"""The tuning script. It runs on the security server and is started by a row, never by a person's command:
the console inserts an aegis.tuning_run row in state 'asked' and this script takes it.

In order, exactly: read the lessons, render the three detectors' files, check the floors, prove the
result with each detector's own tool, install, record. A refused floor or a failed proof installs
NOTHING; the run row says which check failed. A preview run renders and proves and never installs.

    aegis_tune.py --once                  take the oldest 'asked' run and finish it
    aegis_tune.py --watch [--interval N]  do that forever
    aegis_tune.py --render-only DIR       render the database's lessons into DIR, touch nothing else
    aegis_tune.py --candidate-dir DIR --verdict-dir DIR
                                          with any of the above: the detectors prove each candidate
                                          themselves, inside their own containers (tune/prove.py, Detectors)
    aegis_tune.py --from-sql              read, render, check floors and prove from the database named by the
                                          PG* variables, claim and write no run row, print the checks as JSON

The database login is a connection string in a file of the secrets folder (/run/aegisforge/tune-db,
the way the intake service gets its own); with no such file, libpq's own environment variables
(PGHOST, PGUSER, PGPASSWORD ...) decide. The password is never a command-line argument. Settings (server role to host name, install target) come
from --settings, a YAML or JSON file; role names are the only place a host name appears.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psycopg  # noqa: E402
import yaml  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402
from psycopg.types.json import Jsonb  # noqa: E402

from tune import bundle, consumer, floors, install, prove, render, scan_ask  # noqa: E402

DSN_FILE = "/run/aegisforge/tune-db"
TABLES = {"falco": "aegis.falco_tuning", "crowdsec": "aegis.crowdsec_tuning", "wazuh": "aegis.wazuh_tuning"}
LESSON_COLUMNS = ("id::text AS id, slug, title, kind, match, action, reason, seen_count, seen_period, origin, "
                  "floor, enabled, created_at, updated_at")


# ---------------------------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------------------------
def connection_string() -> str:
    """The database login: the file in the secrets folder when there is one, otherwise nothing, and
    libpq's own PG* variables decide."""
    try:
        return Path(os.environ.get("AEGIS_TUNE_DSN_FILE", DSN_FILE)).read_text().strip()
    except OSError:
        return ""


def read_lessons(conn: psycopg.Connection) -> list[dict]:
    lessons: list[dict] = []
    with conn.cursor(row_factory=dict_row) as cur:
        for detector, table in TABLES.items():
            cur.execute(f"SELECT {LESSON_COLUMNS} FROM {table} ORDER BY slug")
            for row in cur.fetchall():
                row["detector"] = detector
                row["samples"] = []
                lessons.append(row)
        cur.execute("SELECT detector, tuning_id::text AS tuning_id, kind, line, expect, note "
                    "FROM aegis.tuning_sample ORDER BY created_at, id")
        by_key = {(l["detector"], l["id"]): l for l in lessons}
        for sample in cur.fetchall():
            lesson = by_key.get((sample["detector"], sample["tuning_id"]))
            if lesson:
                lesson["samples"].append({"kind": sample["kind"], "line": sample["line"],
                                          "expect": sample["expect"], "note": sample["note"]})
    return lessons


def last_installed(conn: psycopg.Connection) -> dict | None:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT finished_at, files FROM aegis.tuning_run WHERE state = 'installed' AND NOT preview "
                    "ORDER BY finished_at DESC LIMIT 1")
        return cur.fetchone()


def describe_changes(lessons: list[dict], previous: dict | None, files: dict[str, str]) -> list[dict]:
    """Lessons that differ from the last installed run, then files whose checksum differs."""
    changes: list[dict] = []
    since = previous["finished_at"] if previous else None
    for lesson in sorted(lessons, key=lambda l: (l["detector"], l["slug"])):
        if since is None or lesson["updated_at"] > since:
            added = since is None or lesson["created_at"] > since
            changes.append({"detector": lesson["detector"], "slug": lesson["slug"],
                            "change": "added" if added else "changed"})
    old = (previous or {}).get("files") or {}
    new = render.checksums(files)
    for path in sorted(set(old) | set(new)):
        if path not in old:
            changes.append({"file": path, "change": "added"})
        elif path not in new:
            changes.append({"file": path, "change": "removed"})
        elif old[path] != new[path]:
            changes.append({"file": path, "change": "changed"})
    return changes


# ---------------------------------------------------------------------------------------------
# The pipeline: render, floors, prove, install
# ---------------------------------------------------------------------------------------------
def run_pipeline(lessons: list[dict], settings: dict | None, installer: install.Installer | None, *,
                 preview: bool = False, docker: bool = True, allow_unproven: bool = False,
                 runner: prove.Runner = prove.subprocess_runner,
                 detectors: prove.Detectors | None = None, signing_key: Path | None = None,
                 folder: consumer.Folder | None = None, scan_url: str | None = None,
                 scan_post: scan_ask.Post = scan_ask.http_post) -> dict[str, Any]:
    """Everything but the database. `folder` is the consumer's own folder, when there is one: its rule
    files go in beside the rendered ones, and the floors hold for them too. Returns {"state", "files", "rendered", "checks", "error", "installed"}."""
    cfg = render.merged_settings(settings)
    lessons = render.localized(lessons, cfg)        # the two default folders, as this product names them
    out: dict[str, Any] = {"state": "failed", "files": {}, "rendered": {}, "checks": [], "error": "", "installed": None}
    # The numbers the folder's own Wazuh rules use are theirs: a lesson of ours on one of them, unless
    # it is a floor, stands aside, because their rule of that number is that rule (render.TAKEN_IDS).
    render.TAKEN_IDS = folder.wazuh_ids() if folder is not None and not folder.problems else set()
    aside = [l for l in lessons if render.stands_aside(l)]
    lessons = [l for l in lessons if not render.stands_aside(l)]
    if folder is not None:
        folder.aside = [f"{l['slug']} ({l['action']['rule_id']})" for l in aside]
    try:
        rendered = render.render_all(lessons, cfg)
    except Exception as error:  # a malformed lesson is a failed run with a sentence, not a crash
        out["checks"].append(prove.result("render", False, f"could not render the lessons: {error}"))
        out["error"] = out["checks"][-1]["detail"]
        return out
    if folder is not None and not folder.problems:
        rendered = folder.add_rules(rendered, {int(l["action"]["rule_id"]): l["title"] for l in lessons
                                               if l["detector"] == "wazuh" and l.get("floor") and l.get("enabled", True)
                                               and l["action"].get("rule_id")})
    out["rendered"], out["files"] = rendered, render.checksums(rendered)
    out["checks"].append(prove.result("render", True, f"{len(rendered)} files rendered"))

    checks = floors.check_floors(lessons)
    if folder is not None:
        checks.append(consumer.floor_check(folder, lessons, render.wazuh_rule_ids(lessons)))
    out["checks"] += [{**c, "result": "passed" if c["ok"] else "failed"} for c in checks]
    broken = [c for c in checks if not c["ok"]]
    if broken:
        out["state"] = "refused"
        out["error"] = "Refused, nothing installed. " + " ".join(c["detail"] for c in broken)
        return out

    proofs = prove.prove(rendered, lessons, cfg, runner=runner, docker=docker, detectors=detectors,
                         extra=folder.logtest_pairs() if folder is not None else None,
                         offline_extra=folder.offline_pairs() if folder is not None else None,
                         replays=folder.replays if folder is not None else None)
    out["checks"] += proofs
    failed = [c for c in proofs if c["ok"] is False]
    # A detector this host was told not to wait for is recorded as could not run and holds nothing back.
    unrun = [c for c in proofs if c["ok"] is None and c.get("asked", True)]
    if failed:
        out["error"] = "A proof failed, nothing installed. " + " ".join(f"{c['name']}: {c['detail']}" for c in failed)
        return out
    if unrun and not allow_unproven:
        out["error"] = ("A proof could not run, so nothing was installed: "
                        + "; ".join(f"{c['name']}: {c['detail']}" for c in unrun))
        return out

    # The sealed scanner reads what is about to be installed, when there is one. It reports and never
    # blocks: its entry is in the checks and the preview, and the install goes on whatever it says.
    if scan_url is not None:
        out["checks"].append(scan_ask.check(rendered, scan_url, scan_post))

    if preview or installer is None:
        out["checks"].append(prove.result("install", True, "preview: rendered and proved, nothing installed"))
        out["state"] = "installed"
        return out
    # For other hosts: a signed manifest of exactly these files, staged before the install and put in
    # place after it. A signing failure stops here, so the core host never runs rules the others cannot get.
    version = None
    if signing_key is not None and isinstance(installer, install.LocalDirectory):
        try:
            version = bundle.publish(installer.target, rendered, signing_key)
        except (bundle.Refused, OSError) as error:
            out["checks"].append(prove.result("publish", False, str(error)))
            out["error"] = f"Nothing installed: {error}"
            return out
    try:
        out["installed"] = installer.install(rendered)
    except install.InstallError as error:
        out["checks"].append(prove.result("install", False, str(error)))
        out["error"] = f"Install failed: {error}."
        return out
    if version:
        bundle.commit(installer.target)
        out["checks"].append(prove.result("publish", True, f"signed manifest version {version} published for the other hosts"))
    changed = len(out["installed"]["changed"])
    removed = len(out["installed"].get("removed", []))
    out["checks"].append(prove.result("install", True, f"{changed} files written, "
                                      f"{len(out['installed']['unchanged'])} already identical"
                                      + (f", {removed} no longer rendered and removed" if removed else "")))
    out["state"] = "installed"
    return out


# ---------------------------------------------------------------------------------------------
# Claim and record
# ---------------------------------------------------------------------------------------------
def claim_next(conn: psycopg.Connection) -> dict | None:
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT id::text AS id, preview FROM aegis.tuning_run WHERE state = 'asked' "
                    "ORDER BY asked_at, id LIMIT 1 FOR UPDATE SKIP LOCKED")
        row = cur.fetchone()
        if row:
            cur.execute("UPDATE aegis.tuning_run SET state = 'running', started_at = now() WHERE id = %s", (row["id"],))
        return row


def record(conn: psycopg.Connection, run_id: str, outcome: dict, changes: list[dict]) -> None:
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE aegis.tuning_run SET state = %s, finished_at = now(), changes = %s, files = %s, "
                    "checks = %s, error = %s WHERE id = %s",
                    (outcome["state"], Jsonb(changes), Jsonb(outcome["files"]), Jsonb(outcome["checks"]),
                     outcome["error"], run_id))


def process_once(conn: psycopg.Connection, settings: dict | None, installer: install.Installer | None, *,
                 docker: bool = True, allow_unproven: bool = False, runner: prove.Runner = prove.subprocess_runner,
                 log=print, detectors: prove.Detectors | None = None, signing_key: Path | None = None,
                 config_dir: str | Path | None = None, scan_url: str | None = None,
                 scan_post: scan_ask.Post = scan_ask.http_post) -> str | None:
    """Take the oldest asked run and finish it. Returns its final state, or None when nothing was asked.
    With a consumer's folder, its lessons are first made equal in the tables (by slug, origin consumer);
    a folder that is malformed changes nothing in the tables and the run is refused."""
    run = claim_next(conn)
    if not run:
        return None
    try:
        folder = consumer.Folder(config_dir) if config_dir else None
        if folder is not None:
            folder.problems += consumer.taken_slugs(folder, read_lessons(conn))
            if not folder.problems:
                consumer.sync(conn, folder)
        lessons = read_lessons(conn)
        outcome = run_pipeline(lessons, settings, installer, preview=run["preview"], docker=docker,
                               allow_unproven=allow_unproven, runner=runner, detectors=detectors,
                               signing_key=signing_key, folder=folder, scan_url=scan_url, scan_post=scan_post)
        changes = describe_changes(lessons, last_installed(conn), outcome["rendered"]) if outcome["rendered"] else []
    except Exception as error:   # the row must never be left 'running'
        outcome, changes = {"state": "failed", "files": {}, "error": f"The tuning script crashed: {error}",
                            "checks": [prove.result("script", False, str(error))]}, []
    record(conn, run["id"], outcome, changes)
    log(f"run {run['id']}: {outcome['state']}" + (f" ({outcome['error'][:200]})" if outcome["error"] else ""))
    return outcome["state"]


# ---------------------------------------------------------------------------------------------
def load_settings(path: str | None) -> dict:
    if not path:
        return {}
    text = Path(path).read_text()
    return yaml.safe_load(text) or {}


def settings_file(named: str | None, folder: str | None) -> str | None:
    """The settings file a run reads: the one named, or the consumer folder's own settings.yaml when it has
    one. `prove` always read the folder's own; the resident run read only `--settings`, so a product that
    named its data server in its folder had its floors written for a server called "data", and its own
    samples then failed the proof (a product's data server, 2026-12-29)."""
    if named:
        return named
    own = Path(folder) / "settings.yaml" if folder else None
    return str(own) if own and own.is_file() else None


def make_installer(settings: dict, install_dir: str | None) -> install.Installer:
    """Where the rendered files go on THIS host. Other hosts pull them (tune/pull.py); nothing is pushed."""
    cfg = settings.get("install", {})
    target = install_dir or (cfg.get("dir") if cfg.get("mode") == "local" else None)
    if target:
        return install.LocalDirectory(target)
    if cfg.get("mode") == "remote":
        raise SystemExit("install.mode remote is gone: rules are no longer pushed over SSH. Install on this host with "
                         "--install-dir DIR; every other host pulls a signed manifest (tune/pull.py).")
    raise SystemExit("No install target: pass --install-dir DIR, or set install.mode local and install.dir in the settings file.")


def write_files(directory: str, files: dict[str, str]) -> None:
    for path, text in files.items():
        target = Path(directory) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


def prove_folder(argv: list[str]) -> int:
    """`prove DIR`: prove a consumer's folder with no database, beside the starter lessons. For their own
    pipeline: exit 1 when the folder is malformed, a floor is broken, or a sample does not land where it must."""
    parser = argparse.ArgumentParser(prog="aegis_tune.py prove", description=prove_folder.__doc__.splitlines()[0])
    parser.add_argument("folder")
    parser.add_argument("--settings")
    parser.add_argument("--docker", action="store_true", help="also run the proofs that start the detectors' own images")
    parser.add_argument("--strict", action="store_true", help="fail when a proof could not run")
    args = parser.parse_args(argv)
    folder = consumer.Folder(args.folder)
    args.settings = settings_file(args.settings, args.folder)         # the folder's own: host names, the data folder
    starters = consumer.starter_lessons()
    folder.problems += consumer.taken_slugs(folder, starters)
    outcome = run_pipeline(starters + folder.lessons, load_settings(args.settings), None, preview=True,
                           docker=args.docker, allow_unproven=not args.strict, folder=folder)
    for check in outcome["checks"]:
        word = {True: "passed", False: "FAILED", None: "could not run"}[check["ok"]]
        if check["ok"] is not True:
            print(f"{word:>13}  {check['name']}: {check['detail']}")
    # What the folder changes outside itself is never unseen: each is one line of the proof.
    for line in folder.changes() + folder.stood_in + [f"our lesson {name} stands aside for your rule of the same number"
                                                      for name in folder.aside]:
        print(f"         NOTE  {line}")
    samples = sum(len(l["samples"]) for l in folder.lessons) + sum(
        1 for s in folder.rule_samples if not (s["expect"].get("any") or s["expect"].get("not_rule")))
    replays = sum(len(items) for items in folder.replays.values())
    print(f"{'PROVED' if outcome['state'] == 'installed' else 'NOT PROVED'}: {len(folder.lessons)} lessons, "
          f"{len(folder.rules)} rule files, {samples} samples, {replays} replays in {args.folder}"
          + (f". {outcome['error']}" if outcome["error"] else ""))
    return 0 if outcome["state"] == "installed" else 1


SCHEMA_FILES = ("schema.sql", "roles.sql", "seed_tuning.sql")


def print_schema(out=None) -> int:
    """The tables, the roles and the starter lessons as SQL on standard output, in the order they are
    run, for a consumer who has the image and no checkout:  ... run --rm tune schema | psql -d aegis
    Every statement can be run again. Needs no database and no secret."""
    out = sys.stdout if out is None else out
    folder = Path(__file__).resolve().parents[1] / "db"
    missing = [name for name in SCHEMA_FILES if not (folder / name).is_file()]
    if missing:
        print(f"aegis: {', '.join(missing)} not found in {folder}", file=sys.stderr)
        return 1
    for name in SCHEMA_FILES:
        out.write(f"-- ==== {name} ====\n{(folder / name).read_text().rstrip()}\n\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["prove"]:
        return prove_folder(argv[1:])
    if argv[:1] == ["schema"]:
        return print_schema()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--watch", action="store_true")
    mode.add_argument("--render-only", metavar="DIR")
    mode.add_argument("--from-sql", action="store_true")
    parser.add_argument("--settings")
    parser.add_argument("--install-dir", help="install into this directory instead of the servers")
    parser.add_argument("--interval", type=int, default=5, help="seconds between looks in --watch")
    parser.add_argument("--no-docker", action="store_true", help="skip the proofs that need Docker")
    parser.add_argument("--allow-unproven", action="store_true", help="install even when a proof could not run")
    parser.add_argument("--candidate-dir", help="write each candidate here for the detectors to prove themselves")
    parser.add_argument("--verdict-dir", help="where the detectors write their answers")
    parser.add_argument("--detectors", default=os.environ.get("AEGIS_TUNE_DETECTORS", "falco,wazuh,crowdsec"),
                        help="the detectors whose answer is waited for, comma separated")
    parser.add_argument("--verdict-wait", type=int, default=180, help="seconds to wait for the detectors")
    parser.add_argument("--config", default=os.environ.get("AEGIS_CONFIG_DIR", ""),
                        help="the consumer's own folder (lessons, rules, samples, hooks); default /config when it holds any")
    args = parser.parse_args(argv)

    if bool(args.candidate_dir) != bool(args.verdict_dir):
        parser.error("--candidate-dir and --verdict-dir go together")
    detectors = None
    if args.candidate_dir:
        names = [n.strip() for n in args.detectors.split(",") if n.strip()]
        unknown = sorted(set(names) - set(prove.Detectors.CHECKS))
        if unknown:
            parser.error(f"unknown detector: {', '.join(unknown)}")
        detectors = prove.Detectors(args.candidate_dir, args.verdict_dir, names, wait=args.verdict_wait)

    # The consumer's folder: the one named, or /config when it is mounted. An EMPTY folder is a folder
    # with no lessons, so the consumer's lessons leave the tables: a removed file removes its row.
    config_dir = args.config or ("/config" if Path("/config").is_dir() else None)
    # Its own settings.yaml names its hosts and folders, for this run as for `prove`.
    settings = load_settings(settings_file(args.settings, config_dir))

    # The key the core host signs its rules with, when it has one. A single host needs none.
    signing_key = Path(os.environ.get("AEGIS_RULES_SIGNING_KEY", "/run/aegisforge/rules-signing-key"))
    signing_key = signing_key if signing_key.is_file() else None

    with psycopg.connect(connection_string()) as conn:
        if args.render_only:
            lessons = read_lessons(conn)
            files = render.render_all(lessons, settings)
            write_files(args.render_only, files)
            broken = [c for c in floors.check_floors(lessons) if not c["ok"]]
            for check in broken:
                print(f"REFUSED {check['name']}: {check['detail']}", file=sys.stderr)
            print(json.dumps(render.checksums(files), indent=2))
            return 2 if broken else 0
        if args.from_sql:
            lessons = read_lessons(conn)
            outcome = run_pipeline(lessons, settings, None, preview=True, docker=not args.no_docker,
                                   allow_unproven=args.allow_unproven, detectors=detectors)
            print(json.dumps({"state": outcome["state"], "error": outcome["error"], "checks": outcome["checks"]},
                             indent=2, default=str))
            return 0 if outcome["state"] == "installed" else 1
        installer = make_installer(settings, args.install_dir)
        stop = {"now": False}
        signal.signal(signal.SIGTERM, lambda *_: stop.update(now=True))
        while True:
            state = process_once(conn, settings, installer, docker=not args.no_docker,
                                 allow_unproven=args.allow_unproven, detectors=detectors, signing_key=signing_key,
                                 config_dir=config_dir, scan_url=os.environ.get("AEGIS_SCAN_URL"))
            if args.once:
                return 0 if state in (None, "installed") else 1
            if state is None:
                if stop["now"]:
                    return 0
                time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
