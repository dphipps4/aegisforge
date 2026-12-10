#!/usr/bin/env python3
"""The weekly channel test: one clearly marked TEST message down every enabled channel, at quiet priority.

A page nobody has seen arrive this quarter is a page that may not arrive. This sends through the same
channel code the real alerts use, so it proves the real route.

For each enabled channel with a secret installed it sends the message, then records last_test_at and
last_test_ok on the channel row. It also writes one drill_result row of kind 'channel_test'. A channel that
is switched off, or has no secret, is skipped and says so.

Exit status is a bitmask of the channels that failed:
    1 ntfy   2 slack   4 betterstack   8 email   16 no channel could be tested at all
So 0 is "every enabled channel delivered". systemd runs this with OnFailure= and a heartbeat, so a failed
test, and a test that never ran, both reach a person.

The message is quiet on every channel: ntfy low priority, email marked [TEST], Better Stack a drill
incident that resolves itself. A test must not wake anyone.
"""
from __future__ import annotations

import datetime as dt
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aegis_db import DatabaseDown, DatabaseRejected  # noqa: E402
from aegis_intake import Config, Intake, build_runtime  # noqa: E402
from channels.base import Message  # noqa: E402

BITS = {"ntfy": 1, "slack": 2, "betterstack": 4, "email": 8}
NOTHING_TESTED = 16


def run(intake: Intake, now: dt.datetime | None = None, out=print) -> int:
    now = now or dt.datetime.now(dt.timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%MZ")
    msg = Message("test", "TEST PAGE (weekly, no action needed)",
                  f"Scheduled test of the alert channels, {stamp}. If you read this the channel works.",
                  quiet=True, detector="test")
    intake.store.refresh()
    mask, stages = 0, []
    for row in intake.store.rows:
        name = row["name"]
        if name not in intake.channels:
            continue
        if not row.get("enabled"):
            out(f"page-test: {name} is switched off, skipped")
            continue
        started = time.monotonic()
        result = intake._send_one(name, msg, row.get("settings") or {})
        seconds = round(time.monotonic() - started, 2)
        if result["status"] == "off":
            out(f"page-test: {name} has no secret installed, skipped")
            continue
        ok = result["status"] == "sent"
        out(f"page-test: {name} {'sent' if ok else 'FAILED: ' + result['detail']}")
        stages.append({"name": name, "seconds": seconds, "ok": ok})
        if not ok:
            mask |= BITS[name]
        try:
            intake.db.mark_test(name, ok)
        except (DatabaseDown, DatabaseRejected):
            out(f"page-test: could not record the {name} result (database unreachable)")
    if not stages:
        out("page-test: no channel is switched on with a secret installed; nothing could be told")
        mask |= NOTHING_TESTED
    try:
        failed = [s["name"] for s in stages if not s["ok"]]
        intake.db.insert_drill_result(
            "channel_test", mask == 0, round(sum(s["seconds"] for s in stages), 2), stages,
            "all channels delivered" if mask == 0 else "failed: " + (", ".join(failed) or "no channel tested"))
    except (DatabaseDown, DatabaseRejected):
        out("page-test: could not record the drill result (database unreachable)")
    return mask


def main() -> int:
    return run(build_runtime(Config.from_env()))


if __name__ == "__main__":
    raise SystemExit(main())
