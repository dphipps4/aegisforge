"""ntfy: a push to a self-hosted server that is closed to anyone without a token.

Secret file channels/ntfy:  url=<server address, no topic>   token=<publish token>
Settings (the channel row): topic (letters, digits, - and _ only), urgent_level (default 12).

A message is urgent at or above urgent_level, high below it. A test is low: it must not wake anyone.
"""
from __future__ import annotations

import re

from aegis_scrub import scrub

from .base import Channel, Message, clamp_int, http_post

_TOPIC = re.compile(r"[A-Za-z0-9_-]{1,64}")


class Ntfy(Channel):
    name = "ntfy"

    def configured(self) -> bool:
        s = self.secrets()
        return bool(s.get("url") and s.get("token"))

    def priority(self, msg: Message, settings: dict) -> str:
        if msg.quiet:
            return "low"
        if msg.urgent or msg.level >= clamp_int(settings.get("urgent_level"), 1, 15, 12):
            return "urgent"
        return "high"

    def send(self, msg: Message, settings: dict) -> tuple[bool, str]:
        s = self.secrets()
        topic = str(settings.get("topic") or "alerts")
        if not _TOPIC.fullmatch(topic):
            raise ValueError("ntfy topic must be letters, digits, - and _")
        secrets = list(s.values())
        title = scrub(msg.title, secrets).encode("ascii", "replace").decode()[:200]
        body = scrub(msg.body, secrets)[:1500]
        headers = {
            "Authorization": f"Bearer {s['token']}",
            "Title": title,
            "Priority": self.priority(msg, settings),
            "Tags": "white_check_mark,test" if msg.quiet else f"rotating_light,{msg.detector or 'aegis'}",
        }
        http_post(f"{s['url'].rstrip('/')}/{topic}", body.encode(), headers)
        return True, f"ntfy: sent at {headers['Priority']}"
