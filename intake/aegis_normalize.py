"""Turn what each detector sends into one shape: the aegis.alert row.

LEVELS. The alert table keeps Wazuh's 0 to 15 scale; the other two detectors are mapped onto it so a
channel's one minimum level means the same thing for all three.

  Falco priority   level   why
  Emergency        15
  Alert            14
  Critical         13      urgent on ntfy (12 and up); reaches email (its default minimum is 12)
  Error            11      high on ntfy
  Warning          10      reaches ntfy by default, as the source forwarder's "warning" floor did
  Notice            7      recorded only
  Informational     5      recorded only
  Debug             3      recorded only

  CrowdSec decision   level   why
  ban                 3       a ban is work already done: the address is blocked before anyone is told, and
                              nothing is left to act on. It is recorded and shown, never pushed, unless a
                              person lowers a channel's minimum on purpose.
  any other type      2       a captcha or a throttle is milder still

The state of a row is 'blocked' for a CrowdSec ban, 'told' when a channel delivered it, else 'recorded'.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from dataclasses import dataclass, field

from aegis_scrub import evidence, scrub
from channels.base import Message

FALCO_LEVELS = {"EMERGENCY": 15, "ALERT": 14, "CRITICAL": 13, "ERROR": 11, "WARNING": 10,
                "NOTICE": 7, "INFORMATIONAL": 5, "INFO": 5, "DEBUG": 3}
CROWDSEC_BAN_LEVEL = 3
CROWDSEC_OTHER_LEVEL = 2
ROLES = ("web", "data", "security")
LADDER_EVENTS = ("trip", "hold", "release", "auto_release", "drill", "rotate", "failover", "release_timer_failed")
#: How loud each ladder event is on Wazuh's scale, and whether it must be heard at once.
LADDER_LEVELS = {"trip": 15, "hold": 12, "release": 10, "auto_release": 12, "drill": 3,
                 "rotate": 13, "failover": 14, "release_timer_failed": 15}
LADDER_URGENT = {"trip", "failover", "release_timer_failed"}
LADDER_TITLES = {
    "trip": "Response ladder tripped",
    "hold": "Response ladder held by a person",
    "release": "Response ladder released by a person",
    "auto_release": "Response ladder released itself: NOT an all-clear",
    "drill": "Response ladder drill",
    "rotate": "Credentials rotated",
    "failover": "Failover started",
    "release_timer_failed": "The release timer could not be armed: the hold has no time limit",
}


class BadEvent(ValueError):
    """The body was not the shape this endpoint expects."""


@dataclass
class Alert:
    detector: str
    rule_id: str
    rule_name: str
    server: str
    level: int
    summary: str
    raw: dict
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    at: str = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc).isoformat())
    state: str = "recorded"
    told_channels: list[str] = field(default_factory=list)
    kind: str = ""        # for a CrowdSec decision: ban, captcha, ...
    log: str = ""         # the evidence text, never stored: only sent

    @property
    def dedupe_key(self) -> str:
        return f"{self.detector}:{self.rule_id}:{self.server}"

    def row(self) -> dict:
        return {"id": self.id, "at": self.at, "detector": self.detector, "rule_id": self.rule_id,
                "rule_name": self.rule_name, "server": self.server, "level": self.level,
                "summary": self.summary, "raw": self.raw, "state": self.state,
                "told_channels": list(self.told_channels), "dedupe_key": self.dedupe_key}


def role_for(name: str, roles: dict[str, str] | None = None) -> str:
    """A server's role name: web, data or security. The name itself is never kept."""
    name = str(name or "").strip().lower()
    if roles and name in roles:
        return roles[name]
    if name in ROLES:
        return name
    match = re.search(r"(?<![a-z])(web|data|security)(?![a-z])", name)
    return match.group(1) if match else ""


def _level(value) -> int:
    try:
        return max(0, min(15, int(value)))
    except (TypeError, ValueError):
        return 0


def _text(value, limit: int = 300) -> str:
    return scrub(str(value or ""))[:limit]


def from_wazuh(payload: dict, roles: dict[str, str] | None = None) -> list[Alert]:
    if not isinstance(payload, dict) or not isinstance(payload.get("rule"), dict):
        raise BadEvent("not a Wazuh alert: no rule")
    rule = payload["rule"]
    server = role_for((payload.get("agent") or {}).get("name", ""), roles)
    description = _text(rule.get("description") or "Wazuh alert")
    rule_id = str(rule.get("id", "") or "unknown")
    where = f" on {server}" if server else ""
    return [Alert("wazuh", rule_id, description, server, _level(rule.get("level")),
                  f"Wazuh rule {rule_id} fired{where}: {description}.", payload,
                  log=str(payload.get("full_log", "")))]


def from_falco(payload: dict, roles: dict[str, str] | None = None) -> list[Alert]:
    if not isinstance(payload, dict) or not payload.get("rule"):
        raise BadEvent("not a Falco event: no rule")
    rule = _text(payload["rule"], 200)
    priority = str(payload.get("priority", "")).strip().upper()
    server = role_for(payload.get("hostname", ""), roles)
    where = f" on {server}" if server else ""
    output = _text(payload.get("output", ""), 400)
    return [Alert("falco", rule, rule, server, FALCO_LEVELS.get(priority, 5),
                  f"Falco rule '{rule}' fired{where} at {priority.lower() or 'unknown'} priority.", payload,
                  log=str(payload.get("output", "")) or output)]


def _crowdsec_alerts(payload) -> list[dict]:
    """CrowdSec sends a list of alerts, each with decisions; accept one alert or a bare list of decisions."""
    items = payload if isinstance(payload, list) else [payload]
    out = []
    for item in items:
        if not isinstance(item, dict):
            raise BadEvent("not a CrowdSec notification")
        if "decisions" in item:
            out.append(item)
        elif "value" in item:
            out.append({"decisions": [item], "machine_id": item.get("machine", ""), "scenario": item.get("scenario", "")})
        else:
            raise BadEvent("not a CrowdSec notification: no decisions")
    return out


def from_crowdsec(payload, roles: dict[str, str] | None = None) -> list[Alert]:
    alerts = []
    for item in _crowdsec_alerts(payload):
        server = role_for(item.get("machine_id") or item.get("machine", ""), roles)
        for decision in item.get("decisions") or []:
            if not isinstance(decision, dict):
                raise BadEvent("not a CrowdSec decision")
            kind = str(decision.get("type", "ban")).lower() or "ban"
            scenario = _text(decision.get("scenario") or item.get("scenario") or "unknown", 200)
            value = str(decision.get("value", ""))
            duration = str(decision.get("duration", ""))
            blocked = kind == "ban"
            where = f" on {server}" if server else ""
            alert = Alert("crowdsec", scenario, scenario, server,
                          CROWDSEC_BAN_LEVEL if blocked else CROWDSEC_OTHER_LEVEL,
                          f"CrowdSec {'blocked' if blocked else 'acted on'} an address{where} for {scenario}.",
                          {"decision": decision, "scenario": scenario, "machine_id": item.get("machine_id", "")},
                          kind=kind, log=f"{value} -> {kind} {duration} for {scenario}")
            if blocked:
                alert.state = "blocked"
            alerts.append(alert)
    return alerts


def category(detector: str, raw: dict, rule_id: str) -> str:
    """A short rule category for the weekly summary. The database computes the same thing in SQL."""
    try:
        if detector == "wazuh":
            return str((raw.get("rule", {}).get("groups") or [""])[0]) or "other"
        if detector == "falco":
            return str((raw.get("tags") or [""])[0]) or "other"
    except (AttributeError, TypeError, IndexError):
        return "other"
    return re.sub(r"^.*/", "", rule_id).split("-")[0] or "other"


def alert_message(alert: Alert):
    """The Message a channel sends for an alert."""
    title = f"[{alert.detector} L{alert.level}] {alert.rule_name}"
    where = f"server: {alert.server}\n" if alert.server else ""
    body = f"{where}rule: {alert.rule_id} level {alert.level}\n{evidence(alert.log)}"
    return Message("alert", title, body, level=alert.level, detector=alert.detector, rule_id=alert.rule_id,
                   server=alert.server, evidence=alert.log)


def ladder_message(payload: dict):
    """The Message for POST /v1/ladder. Raises BadEvent for an event the ladder does not have."""
    # "action" is what the ladder called this field before it was corrected; a ladder not yet updated
    # is still heard.
    if isinstance(payload, dict) and "event" not in payload and "action" in payload:
        payload = {**payload, "event": payload["action"]}
    if not isinstance(payload, dict) or payload.get("event") not in LADDER_EVENTS:
        raise BadEvent("event must be one of: " + ", ".join(LADDER_EVENTS))
    event = payload["event"]
    server = role_for(payload.get("server", ""))
    summary = _text(payload.get("summary") or LADDER_TITLES[event], 240)
    title = LADDER_TITLES[event] + (f" on {server}" if server else "")
    body = summary if summary != LADDER_TITLES[event] else ""
    return Message("ladder", title, body, level=LADDER_LEVELS[event], detector="ladder",
                   rule_id=_text(payload.get("rule", ""), 100), server=server, event=event,
                   urgent=event in LADDER_URGENT, evidence=str(payload.get("evidence", "")))
