# Alerts and channels

An alert that reaches nobody is a log line. AegisForge sends to several channels, and each works by
itself: if one is down, the others still deliver.

| Channel | What it is for | Needs |
|---|---|---|
| ntfy | A push to your phone. Runs on your own security server. | Nothing outside your servers |
| Slack | A message in a channel, and a Friday summary | An incoming webhook |
| Better Stack | A phone call when the ladder trips; outside uptime checks; heartbeats for scheduled jobs | A Better Stack account. Optional. |
| Email | An independent second path for ladder events | A mail server. Off until configured. |

## What is sent, and when

Every event from the three detectors goes through one small service on the security server,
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

Tokens are typed once into the console's Channels screen, or with the command below. They are
written to Vault and never shown again. No token is ever stored in the database or in a file in
the repository.

### ntfy

On from the start. Install the ntfy app on your phone, point it at your security server on the
administration path, and subscribe to the topic `alerts` with the read token that setup printed
once.

### Slack

In Slack: **Apps**, **Incoming Webhooks**, **Add to Slack**, choose a channel, copy the URL.

    ./aegis channels set slack

### Better Stack

Create a team for AegisForge, then an API token under **Settings**, **API tokens**.

    ./aegis channels set betterstack
    ./aegis betterstack sync

The second command creates, from the file `intake/betterstack.example.json` that you copy and edit:

- **uptime checks** on your site from outside, every 5 minutes, which open an incident only after
  5 minutes of continued failure. Shorter than that, and every deploy looks like an outage;
- **heartbeats**, one for each scheduled job (backups, the weekly channel test, the monthly
  recovery drill). A job that does not report in time opens an incident by itself. This is what
  catches a backup that silently stopped.

Connect Better Stack to Slack in Better Stack's own settings if you want incidents posted there as
well. With both that and the direct Slack channel on, an incident appears twice in Slack.

### Email

    ./aegis channels set email

Asks for a mail server, a sender and a recipient. Connections use TLS 1.2 or newer.

## Limits that stop a flood

- One Better Stack incident for a given rule every 15 minutes at most. The cooldown is spent only
  by a message that was delivered, so a failed send does not silence the next one.
- Every rule that tells a person has its own cooldown in the tuning tables.
- CrowdSec bans are grouped; only a surge is told.

## The weekly test

Every Monday one marked **TEST** message goes down every channel at quiet priority, so it does not
wake anyone. Each channel's result is shown on the Channels screen. A channel that fails its test
is itself an alert, through the others, and through a heartbeat that the test must report to.

Send one now from the Channels screen, or:

    ./aegis channels test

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
