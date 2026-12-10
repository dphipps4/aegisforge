"""The four channels, in the order they are tried."""
from __future__ import annotations

from pathlib import Path

from .base import Channel, Message
from .betterstack import BetterStack
from .email import Email
from .ntfy import Ntfy
from .slack import Slack

NAMES = ("ntfy", "slack", "betterstack", "email")


def build_channels(secret_dir: Path | str, state_dir: Path | str, **overrides) -> dict[str, Channel]:
    """name -> channel. `overrides` lets a test hand in a clock, a post function or an SMTP factory."""
    return {
        "ntfy": Ntfy(secret_dir),
        "slack": Slack(secret_dir),
        "betterstack": BetterStack(secret_dir, state_dir, **overrides.get("betterstack", {})),
        "email": Email(secret_dir, **overrides.get("email", {})),
    }


__all__ = ["BetterStack", "Channel", "Email", "Message", "NAMES", "Ntfy", "Slack", "build_channels"]
