#!/usr/bin/env python3
"""Post the weekly Slack summary: the last seven days by detector and rule category, once per ISO week.

The week is marked done only after Slack accepted the post, so a failed post is tried again on the next run.
With Slack off, or the weekly_summary setting false, nothing is posted. Exit 1 when the post failed, so the
unit's heartbeat and failure alarm fire; 0 otherwise.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aegis_db import DatabaseDown, DatabaseRejected  # noqa: E402
from aegis_intake import Config, build_runtime  # noqa: E402
from channels.slack import post_weekly  # noqa: E402


def main() -> int:
    intake = build_runtime(Config.from_env())
    intake.store.refresh()
    row = next((r for r in intake.store.rows if r["name"] == "slack"), None)
    if not row or not row.get("enabled"):
        print("weekly-summary: slack is switched off")
        return 0
    try:
        print("weekly-summary:", post_weekly(intake.channels["slack"], intake.db, row.get("settings") or {},
                                             intake.config.state_dir / "slack-week.json"))
    except (DatabaseDown, DatabaseRejected):
        print("weekly-summary: the database is unreachable; will try again", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"weekly-summary: the post failed ({type(exc).__name__}); the week stays unmarked", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
