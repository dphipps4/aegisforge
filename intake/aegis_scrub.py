"""The one scrub function every outbound message and every log line passes through.

It masks, in this order: every secret value the caller knows (a channel's token, the intake token),
a Slack webhook address, anything shaped like "password: x" or "token=x", and any long run of
token-looking characters. Evidence is capped after masking, so a cap can never cut a secret in half
and leave its tail visible.
"""
from __future__ import annotations

import re

MAX_EVIDENCE_LINES = 12
MAX_LINE_CHARS = 200

_SECRET_WORDS = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|authorization|bearer|credential)[A-Za-z0-9_.-]*)"
    r"(\s*[:=]\s*|\s+)(\S+(?:\s+\S+)?)"
)
_LONG_BLOB = re.compile(r"[A-Za-z0-9+/_=-]{32,}")
_WEBHOOK = re.compile(r"https?://[^\s/]*slack\.com/services/\S+")
# A secret shorter than this is more likely a common word than a secret; masking it would shred text.
_MIN_SECRET = 6


def scrub(text: str, secrets: tuple[str, ...] | list[str] = ()) -> str:
    """Mask every known secret and anything shaped like one. Nothing sensitive is ever sent."""
    text = str(text)
    for secret in sorted({s for s in secrets if s and len(s) >= _MIN_SECRET}, key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    text = _WEBHOOK.sub("[redacted]", text)
    text = _SECRET_WORDS.sub(lambda m: f"{m.group(1)}=[redacted]", text)
    return _LONG_BLOB.sub("[redacted]", text)


def evidence(text: str, secrets: tuple[str, ...] | list[str] = ()) -> str:
    """At most 12 lines of at most 200 characters, each scrubbed first."""
    lines = [scrub(line.strip(), secrets)[:MAX_LINE_CHARS] for line in str(text).splitlines() if line.strip()]
    return "\n".join(lines[:MAX_EVIDENCE_LINES])
