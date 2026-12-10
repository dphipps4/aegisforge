# Alert intake and the four channels

Intake is one small service on the security server. Wazuh, Falco and CrowdSec send it their events. It
writes one row per event to `aegis.alert`, then tells people through the channels that are switched on.
It needs Python 3.12 and, for Postgres, psycopg 3 (`requirements.txt`). Nothing else.

## What it listens for

It listens on `AEGIS_INTAKE_BIND` (default `127.0.0.1`, set it to the private-network address) and
`AEGIS_INTAKE_PORT` (default 8480). Every POST must carry the shared token, either as
`Authorization: Bearer <token>` or as `X-Aegis-Token: <token>`. With no token installed, intake answers
503 to every POST and accepts nothing.

| Request | Body | What happens |
|---|---|---|
| `POST /v1/wazuh` | the alert JSON Wazuh's integration sends | one alert row |
| `POST /v1/falco` | falcosidekick's webhook JSON | one alert row |
| `POST /v1/crowdsec` | CrowdSec's notification JSON: one alert, a list of alerts, or a list of decisions | one alert row per decision |
| `POST /v1/ladder` | `{"event": ..., "server": "data", "summary": "...", "evidence": "..."}` | tells the channels; no row |
| `GET /healthz` | none | `{"ok": true}`, no token, nothing else |

The ladder events are `trip`, `hold`, `release`, `auto_release`, `drill`, `rotate`, `failover` and
`release_timer_failed`. The ladder agent records its own rows in `aegis.ladder_event`; intake only tells.
A ladder event goes to every enabled channel, including those marked ladder-only, whatever their minimum
level. `trip`, `failover` and `release_timer_failed` are urgent on ntfy. `release_timer_failed` means a
release timer could not be armed, so a hold has no time limit: it tells every channel at once.

## What it does with an event

1. **Normalizes it** into the `aegis.alert` shape. `server` is a role name (`web`, `data`, `security`).
   `level` is on Wazuh's 0 to 15 scale; Falco priorities and CrowdSec decisions are mapped onto it by the
   table at the top of `aegis_normalize.py`. A Falco Critical is 13, Error 11, Warning 10, Notice 7. A
   CrowdSec ban is 3, because the address is already blocked and there is nothing for a person to do.
2. **Tells people.** For each enabled channel whose minimum level the event reaches (and, for a ladder-only
   channel, only ladder events), it calls the channel in its own thread, inside its own `try`, with an 8
   second timeout. One channel failing never stops another. A channel with no secret installed reports
   `off`.
3. **Writes the row** with `state` set to `blocked` for a CrowdSec ban, `told` when at least one channel
   delivered, otherwise `recorded`, and `told_channels` naming who delivered.

Every outbound text and every log line passes through one scrub function (`aegis_scrub.py`): it masks every
secret this service holds, secret-shaped words such as `password: x` or `token=x`, and any run of 32 or more
token-like characters, then caps evidence at 12 lines of 200 characters.

## If the database is down

Telling a person never waits for the database. Intake keeps the channel settings in memory and in
`/var/lib/aegisforge/intake-channels.json`, refreshed in the background every minute; with no database and no
cache it uses the defaults from `db/schema.sql`. An event the database will not take is written as one file
to `/var/lib/aegisforge/intake-spool/`, named so that sorting the names orders the events. A background loop
writes the spool to Postgres every 15 seconds, oldest first, stopping at the first failure. Each row carries
the id intake chose and is inserted with `ON CONFLICT (id) DO NOTHING`, so a replay never makes a second row.
A row Postgres answers and refuses is moved to `intake-spool/rejected/` so it never blocks the rows behind.

## The channels

Each channel reads its secret from `/run/aegisforge/channels/<name>`, rendered from Vault by the installer: a
file of `key=value` lines. Never from a command line, never from an environment variable. No file, no
channel: it is off and nothing else changes. Settings that are not secret (topic, cooldown) come from the
`aegis.channel` row. No address that carries a secret is ever read from the database, so a stolen console
session cannot redirect a token.

- **ntfy** (`channels/ntfy.py`): `url=`, `token=`. Setting `topic`, `urgent_level` (default 12). Urgent at or
  above `urgent_level`, high below it.
- **Slack** (`channels/slack.py`): `webhook=`. A direct incoming webhook. `weekly_summary.py` posts the last
  seven days by detector and rule category once per ISO week, and marks the week done only after Slack
  accepted the post. When both this channel and Better Stack's own Slack connection are on, an incident
  shows twice in Slack.
- **Better Stack** (`channels/betterstack.py`): `token=`, optional `requester_email=`, `incidents_url=`. A
  trip opens an incident that phones (setting `call_on_ladder`). Hold, auto-release, rotate, failover and
  release-timer-failed open incidents that push and do not phone. A release resolves the incident ids the
  trip stored in `/var/lib/aegisforge/intake-state/`, and a 409 counts as success. An ordinary alert opens
  an incident that does not phone, once per rule per `cooldown_seconds` (default 900); the cooldown starts
  only after Better Stack accepted the incident. Setting `skip_rules` lists rule ids whose trip already has
  its own incident. A test opens a `[DRILL]` incident and resolves it at once.
- **Email** (`channels/email.py`): `host=`, `port=`, `from=`, `to=`, `user=`, `password=`. STARTTLS before the
  login, certificate and host name verified, TLS 1.2 at least.
- **Monitors** (`channels/monitors.py`): `python3 -m channels.monitors betterstack.example.json [--apply]`
  syncs uptime monitors, heartbeats and a status page from a file. It shows the plan without `--apply`, only
  sends what differs, and never deletes unless a URL is under `retired_urls`. A heartbeat's address is read
  from the create response and written to `--heartbeats-out` (mode 0600); it is never printed.

## The weekly test

`page_test.py` sends one marked TEST message down every enabled channel that has a secret, at quiet priority
(ntfy low, email `[TEST]`, a Better Stack drill). It writes `last_test_at` and `last_test_ok` on each channel
row and one `drill_result` row of kind `channel_test`. The exit code is a bitmask: 1 ntfy, 2 Slack, 4 Better
Stack, 8 email, 16 when no channel could be tested at all. The systemd unit fails its heartbeat on a non-zero
exit, and a run that never happens leaves the heartbeat late.

## Wazuh integration

Wazuh runs `wazuh_integration.py <alert file> ...`. Only the first argument is read. The path must match the
integration daemon's one temporary-file shape in full, must not be a symlink, and must be owned by root;
anything else is refused. The intake address and token come from `/run/aegisforge/intake-url` and
`/run/aegisforge/intake-token`. It always exits 0, so a delivery problem can never crash the daemon.

## Better Stack probe addresses

`betterstack_probe_addresses.py` runs daily. It fetches Better Stack's published probe list, keeps the valid
addresses, and writes them one per line to the file `betterstack-probes` in
`/var/lib/aegisforge/address-lists/`, only when the content differs. A failed or empty download leaves the
old list in place and exits 1. The tuning script installs the file as a CrowdSec trust list.

## Heartbeats and failure alarms

`heartbeat.sh ok|fail <unit>` pings the unit's Better Stack heartbeat from `/run/aegisforge/heartbeats.env`
(`AEGIS_HEARTBEAT_<UNIT>`). The address goes to curl on standard input, never on a command line, and the
script always exits 0. `aegisforge-unit-failed@.service` runs `unit-failed-alarm.sh` (syslog at crit, with the
unit's last journal lines) and `heartbeat.sh fail`. Every unit in `systemd/` names it in `OnFailure=`.

## Files it reads

`/run/aegisforge/intake-token`, `/run/aegisforge/intake-url` (the Wazuh script), `/run/aegisforge/intake-db`
(a libpq connection string), `/run/aegisforge/channels/{ntfy,slack,betterstack,email}`,
`/run/aegisforge/heartbeats.env`, `/etc/aegisforge/server-roles.json` (optional: `{"host-name": "web"}`).
It writes only under `/var/lib/aegisforge/`. Every path can be moved with an `AEGIS_INTAKE_*` environment
variable, which holds a path and never a secret.

## Container

`docker build -t aegis-intake intake/` builds a `python:3.12-slim` image with a non-root user and no build
tools. Mount `/run/aegisforge` read-only and `/var/lib/aegisforge` read-write.

## Not built here

CrowdSec bans are not grouped into one message; they are below every default minimum, so none is sent. A
surge detector (many bans in a short time raising one alert) is a separate piece. Intake keeps no ladder rows.
