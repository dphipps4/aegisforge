# Alerts and channels

An alert that reaches nobody is a log line. AegisForge sends to several channels, and each works by
itself: if one is down, the others still deliver.

| Channel | What it is for | Needs |
|---|---|---|
| ntfy | A push to your phone. Runs on your own security server. | Nothing outside your servers |
| Slack | A message in a channel, and a Friday summary | An incoming webhook |
| Better Stack | A phone call when the ladder trips; outside uptime checks; heartbeats for scheduled jobs | A Better Stack account. Optional. |
| Email | An independent second path for ladder events | A mail server. Off until configured. |

> **Where version 1 stands.** Alert intake and the four channels are built and run in the compose
> application. Each channel is turned on with one secret file, as below. The weekly test, the
> Friday summary and the Better Stack sync are built as scripts with systemd timers
> ([`intake/README.md`](../intake/README.md)); they are not yet part of the compose application.

## What is sent, and when

Every event from the three detectors goes through one small service on the core host,
**intake**. For each event it:

1. writes one row to `aegis.alert`;
2. sends to every channel that is switched on and whose level the event reaches.

Each send is its own guarded call with a short timeout. One channel failing never stops another.

| Level | What it means | What happens |
|---|---|---|
| Below 10 | Worth recording | A row. Nobody is told. |
| 10 to 11 | Worth knowing | Sent to channels set to level 10 |
| 12 and above | Urgent | The same, and ntfy marks it urgent |
| The ladder trips | An incident | Every channel, whatever its level, and Better Stack phones |

A CrowdSec ban is recorded as **blocked** and tells nobody: the work is already done. A surge of
bans, or any ban for attacking SSH, does tell you.

## Setting up each channel

A channel needs two things: its secret, and its switch.

**The secret** is one small file of `key=value` lines in the secrets folder, at
`channels/<name>`. Make it with whatever already makes your secrets, readable by alert intake
(uid 10001), then restart intake. No token is ever stored in the database, in the settings file or
in the repository. A channel with no file is off, and nothing else changes.

**The switch** is the channel's row in `aegis.channel`. Turn it on from the console's Channels
screen, or with SQL:

```sql
UPDATE aegis.channel SET enabled = true WHERE name = 'slack';
```

The console never sees a token. Its Channels screen switches a channel on or off, sets the level
it sends at, and shows the result of its last test.

### ntfy

Switched on from the start. Start the `ntfy` profile, or use an ntfy server you already run. The
file `channels/ntfy`:

    url=https://ntfy.example.com
    token=the token intake publishes with

Install the ntfy app on your phone, point it at the same address, and subscribe to the topic
`alerts` with a read token. The address in the app must match `NTFY_BASE_URL` exactly: `http`
against `https`, a name against a number, even a trailing slash. If it does not, no push arrives
and nothing is logged as an error at either end.

### Slack

In Slack: **Apps**, **Incoming Webhooks**, **Add to Slack**, choose a channel, copy the URL. The
file `channels/slack`:

    webhook=https://hooks.slack.com/services/...

### Better Stack

Create a team for AegisForge, then an API token under **Settings**, **API tokens**. The file
`channels/betterstack`:

    token=your API token

Then create the outside checks. Copy `intake/betterstack.example.json`, edit it, and run the sync
from a checkout, as [`intake/README.md`](../intake/README.md) describes. It shows its plan first
and changes nothing until you add `--apply`. It creates:

- **uptime checks** on your site from outside, every 5 minutes, which open an incident only after
  5 minutes of continued failure. Any shorter, and every deploy looks like an outage;
- **heartbeats**, one for each scheduled job (backups, the weekly channel test, the monthly
  recovery drill). A job that does not report in time opens an incident by itself. This is what
  catches a backup that silently stopped.

Connect Better Stack to Slack in Better Stack's own settings if you want incidents posted there as
well. With both that and the direct Slack channel on, an incident appears twice in Slack.

### Email

The file `channels/email`:

    host=mail.example.com
    port=587
    from=aegisforge@example.com
    to=you@example.com
    user=aegisforge
    password=the mail server's password

Connections use TLS 1.2 or newer, and the server's certificate and name are checked.

## Limits that stop a flood

- One Better Stack incident for a given rule every 15 minutes at most. The cooldown is spent only
  by a message that was delivered, so a failed send does not silence the next one.
- Every rule that tells a person has its own cooldown in the tuning tables.
- CrowdSec bans are grouped; only a surge is told.

## The weekly test

Every Monday, one marked **TEST** message goes down every channel at quiet priority, so it wakes
nobody. Each channel's result is shown on the Channels screen. A channel that fails its test
is itself an alert, through the others, and through a heartbeat that the test must report to.

Send one now with **Send a test** on the Channels screen.

## When things are down

| Down | What happens |
|---|---|
| One channel | The others deliver. The failed channel is noted on the alert's row. |
| The database | Messages still go out, using the channel settings intake last read. The rows are kept in a file and written, in order and once each, when the database returns. Telling a person never waits for the database. |
| The security server | Nothing inside can report it. Better Stack's outside checks and the missed heartbeats do. This is the reason to turn Better Stack on. |
| The release timer could not be armed | Every channel at once, at the highest priority: a hold with no limit is the one outcome the limit exists to prevent. |

## What a message never contains

Every outgoing message passes through one filter that masks tokens, anything shaped like a secret,
and long unreadable strings, and that caps attached evidence at a dozen short lines.
