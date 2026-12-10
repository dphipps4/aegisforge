"""Everything intake needs from Postgres, plus what it does when Postgres is not there.

Three pieces:
  Database       the five statements intake is allowed (see db/roles.sql: insert and update on alert, update
                 of the two test columns on channel, insert on drill_result, select everywhere).
  Spool          one small file per event that the database refused to take, replayed in order.
  ChannelStore   the channel rows, cached in memory and on disk, so telling a person never waits for the
                 database: with Postgres down the last settings read are used.

The connection string is read from a file, never from a command line or an environment variable.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from channels.base import private_write

# What the channel table holds on a fresh install (db/schema.sql), used only when the database has
# never been reachable and nothing was cached.
DEFAULT_CHANNELS = [
    {"name": "ntfy", "enabled": True, "min_level": 10, "ladder_only": False,
     "settings": {"topic": "alerts", "urgent_level": 12}},
    {"name": "slack", "enabled": False, "min_level": 10, "ladder_only": False, "settings": {"weekly_summary": True}},
    {"name": "betterstack", "enabled": False, "min_level": 10, "ladder_only": False,
     "settings": {"cooldown_seconds": 900, "call_on_ladder": True}},
    {"name": "email", "enabled": False, "min_level": 12, "ladder_only": True, "settings": {}},
]


class DatabaseDown(Exception):
    """Postgres could not be reached. Nothing is lost: the event is spooled."""


class DatabaseRejected(Exception):
    """Postgres answered and refused the row. Retrying will not help."""


class Database:
    """The real thing. psycopg 3 is imported when first used, so tests and the spool need not have it."""

    def __init__(self, dsn_file: Path | str):
        self.dsn_file = Path(dsn_file)

    def _connect(self):
        import psycopg
        try:
            dsn = self.dsn_file.read_text().strip()
        except OSError as exc:
            raise DatabaseDown(f"no connection string: {exc}") from exc
        try:
            return psycopg.connect(dsn, connect_timeout=3, autocommit=True)
        except psycopg.OperationalError as exc:
            raise DatabaseDown(str(exc)[:200]) from exc

    def _run(self, sql: str, params: tuple = (), fetch: bool = False):
        import psycopg
        conn = self._connect()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall() if fetch else None
        except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
            raise DatabaseDown(str(exc)[:200]) from exc
        except psycopg.Error as exc:
            raise DatabaseRejected(str(exc)[:200]) from exc
        finally:
            conn.close()

    def channels(self) -> list[dict]:
        rows = self._run("SELECT name, enabled, min_level, ladder_only, settings FROM aegis.channel ORDER BY name",
                         fetch=True)
        return [{"name": n, "enabled": e, "min_level": m, "ladder_only": lo, "settings": s or {}}
                for n, e, m, lo, s in rows]

    def insert_alert(self, row: dict) -> None:
        """Idempotent on the id the intake chose, so a replayed spool file never makes a second row."""
        from psycopg.types.json import Jsonb
        self._run(
            "INSERT INTO aegis.alert (id, at, detector, rule_id, rule_name, server, level, summary, raw, state,"
            " told_channels, dedupe_key) VALUES (%s::uuid, %s::timestamptz, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
            " ON CONFLICT (id) DO NOTHING",
            (row["id"], row["at"], row["detector"], row["rule_id"], row["rule_name"], row["server"], row["level"],
             row["summary"], Jsonb(row["raw"]), row["state"], row["told_channels"], row["dedupe_key"]))

    def mark_test(self, name: str, ok: bool) -> None:
        self._run("UPDATE aegis.channel SET last_test_at = now(), last_test_ok = %s WHERE name = %s", (ok, name))

    def insert_drill_result(self, kind: str, passed: bool, seconds: float, stages: list, note: str) -> None:
        from psycopg.types.json import Jsonb
        self._run("INSERT INTO aegis.drill_result (kind, passed, seconds, stages, note) VALUES (%s, %s, %s, %s, %s)",
                  (kind, passed, seconds, Jsonb(stages), note))

    def weekly_counts(self, since) -> list[dict]:
        """Alerts by detector and category since `since`; the category mirrors aegis_normalize.category."""
        rows = self._run(
            "SELECT detector,"
            " coalesce(nullif(CASE detector"
            "   WHEN 'wazuh' THEN raw #>> '{rule,groups,0}'"
            "   WHEN 'falco' THEN raw #>> '{tags,0}'"
            "   ELSE split_part(regexp_replace(rule_id, '^.*/', ''), '-', 1) END, ''), 'other') AS category,"
            " count(*), count(*) FILTER (WHERE state = 'told')"
            " FROM aegis.alert WHERE at >= %s GROUP BY 1, 2 ORDER BY 3 DESC",
            (since,), fetch=True)
        return [{"detector": d, "category": c, "alerts": n, "told": t} for d, c, n, t in rows]


class Spool:
    """A folder of events waiting for the database. One file each, named so that sorting them is ordering them."""

    def __init__(self, folder: Path | str, clock=time.time_ns):
        self.folder = Path(folder)
        self.clock = clock
        self.lock = threading.Lock()

    def _files(self) -> list[Path]:
        if not self.folder.is_dir():
            return []
        return sorted(p for p in self.folder.glob("*.json") if p.is_file() and not p.is_symlink())

    def pending(self) -> int:
        return len(self._files())

    def append(self, row: dict) -> None:
        with self.lock:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            private_write(self.folder / f"{self.clock():020d}-{row['id']}.json", json.dumps(row))

    def replay(self, db) -> int:
        """Write spooled rows in order. Stops at the first database outage and keeps everything after it.
        A row the database refuses is moved to rejected/ so it never blocks the rows behind it."""
        written = 0
        with self.lock:
            for path in self._files():
                try:
                    row = json.loads(path.read_text())
                except (OSError, ValueError):
                    self._reject(path)
                    continue
                try:
                    db.insert_alert(row)
                except DatabaseDown:
                    break
                except DatabaseRejected:
                    self._reject(path)
                    continue
                path.unlink(missing_ok=True)
                written += 1
        return written

    def reject_row(self, row: dict) -> None:
        """Keep a row the database refused, where a person can read it, out of the replay's way."""
        target = self.folder / "rejected"
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        private_write(target / f"{self.clock():020d}-{row['id']}.json", json.dumps(row))

    def _reject(self, path: Path) -> None:
        target = self.folder / "rejected"
        target.mkdir(exist_ok=True, mode=0o700)
        os.replace(path, target / path.name)


class ChannelStore:
    """The channel rows. `get()` never raises and never waits on Postgres: a stale answer starts a refresh
    in the background and the message goes out on the rows already in hand."""

    def __init__(self, db, cache_path: Path | str, ttl: float = 60.0, clock=time.monotonic, background: bool = True):
        self.db = db
        self.cache_path = Path(cache_path)
        self.ttl = ttl
        self.clock = clock
        self.background = background
        self.rows: list[dict] = self._load_cache() or [dict(c) for c in DEFAULT_CHANNELS]
        self.fresh_at: float | None = None
        self.busy = threading.Event()

    def _load_cache(self) -> list[dict] | None:
        try:
            rows = json.loads(self.cache_path.read_text())
        except (OSError, ValueError):
            return None
        return rows if isinstance(rows, list) and rows else None

    def refresh(self) -> bool:
        """Read the rows now. True when the database answered; on failure the last rows stay in force."""
        try:
            rows = self.db.channels()
        except (DatabaseDown, DatabaseRejected):
            self.fresh_at = self.clock() - self.ttl + 5  # try again soon
            return False
        if rows:
            self.rows = rows
            try:
                private_write(self.cache_path, json.dumps(rows))
            except OSError:
                pass
        self.fresh_at = self.clock()
        return True

    def _refresh_quietly(self) -> None:
        try:
            self.refresh()
        finally:
            self.busy.clear()

    def get(self) -> list[dict]:
        stale = self.fresh_at is None or self.clock() - self.fresh_at > self.ttl
        if stale and self.background and not self.busy.is_set():
            self.busy.set()
            threading.Thread(target=self._refresh_quietly, daemon=True).start()
        return self.rows
