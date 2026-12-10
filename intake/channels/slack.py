"""Slack: a direct incoming webhook, so Slack works for someone with no Better Stack account.

Secret file channels/slack:  webhook=<incoming webhook address>   (a bare one-line file also works)

Also the weekly summary: the last seven days counted by detector and rule category, posted once per
ISO week. The week is marked done only after Slack accepted the post, so a failed post is tried again
on the next run instead of being skipped for a week.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from aegis_scrub import scrub

from .base import Channel, Message, post_json, private_write

SHOWN_ROWS = 25


def _escape(text: str) -> str:
    """Slack reads &, < and > as markup."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Slack(Channel):
    name = "slack"

    def _webhook(self) -> str:
        s = self.secrets()
        return s.get("webhook") or s.get("_", "")

    def configured(self) -> bool:
        return bool(self._webhook())

    def send(self, msg: Message, settings: dict) -> tuple[bool, str]:
        secrets = self.secret_values()
        head = _escape(scrub(msg.title, secrets))
        body = _escape(scrub(msg.body, secrets))[:2500]
        prefix = "TEST " if msg.quiet else ""
        text = f"*{prefix}{head}*" + (f"\n{body}" if body else "")
        post_json(self._webhook(), {"text": text})
        return True, "slack: sent"


def week_label(now: dt.datetime) -> str:
    iso = now.isocalendar()
    return f"{iso[0]}-W{iso[1]:02d}"


def weekly_text(rows: list[dict], week: str) -> str:
    """rows: [{detector, category, alerts, told}]. One line each, busiest first."""
    ranked = sorted(rows, key=lambda r: (-int(r["alerts"]), r["detector"], r["category"]))
    total = sum(int(r["alerts"]) for r in rows)
    told = sum(int(r["told"]) for r in rows)
    lines = [f"{r['detector']:<9}{r['category'][:28]:<30}{int(r['alerts']):>6} alerts {int(r['told']):>5} told"
             for r in ranked[:SHOWN_ROWS]]
    if len(ranked) > SHOWN_ROWS:
        lines.append(f"and {len(ranked) - SHOWN_ROWS} more detector and category pairs")
    head = f"Security summary, week {week}: {total} alerts, {told} told a person, by detector and category"
    return head + ("\n```\n" + "\n".join(lines) + "\n```" if lines else "\nNothing was recorded.")


def post_weekly(channel: Slack, db, settings: dict, state_path: Path, now: dt.datetime | None = None) -> str:
    """Post the summary once for this ISO week. Returns what happened, in a few words."""
    now = now or dt.datetime.now(dt.timezone.utc)
    week = week_label(now)
    try:
        done = json.loads(state_path.read_text()).get("week")
    except (OSError, ValueError, AttributeError):
        done = None
    if done == week:
        return f"week {week} was already posted"
    if not settings.get("weekly_summary", True):
        return "weekly summary is off"
    if not channel.configured():
        return "slack is off"
    text = weekly_text(db.weekly_counts(now - dt.timedelta(days=7)), week)
    post_json(channel._webhook(), {"text": scrub(text, channel.secret_values())})  # raises: the week stays unmarked
    private_write(state_path, json.dumps({"week": week}))
    return f"week {week} posted"
