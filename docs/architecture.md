# What it is and how the parts fit

AegisForge is three things wired together: detection, a response, and a recovery you can time.
Version 1 runs on three servers.

```
                        the internet
                             |
                        80 and 443 only
                             |
   +--------------------+  +--------------------+  +------------------------+
   |  web               |  |  data              |  |  security              |
   |                    |  |                    |  |                        |
   |  your product      |  |  Postgres          |  |  Wazuh manager,        |
   |  the console       |  |   your data        |  |   indexer, dashboard   |
   |                    |  |   the aegis schema |  |  CrowdSec engine       |
   |  Falco             |  |  Falco             |  |  Vault                 |
   |  CrowdSec agent    |  |  CrowdSec bouncer  |  |  ntfy                  |
   |   and bouncer      |  |  Wazuh agent       |  |  alert intake          |
   |  Wazuh agent       |  |  pgBackRest        |  |  the tuning script     |
   |  release puller    |  |  the ladder        |  |  Falco, Wazuh agent    |
   +--------------------+  +--------------------+  +------------------------+
            \____________________ private network ___________________/
            \________ administration path: Google sign-in only ______/
```

**The sentence to remember:** your own servers gain three agents and one set of roles in Postgres.
Everything else arrives on one new server.

## Why three servers

- **web** faces the internet. It holds no data, so losing it costs a rebuild and nothing else.
- **data** holds what matters. Nothing on the internet can reach it.
- **security** holds everything that must survive an attack on the other two: the alarm, the
  evidence, and the authority over every credential. If the data server is lost or locked, you are
  still told, and you can still rotate every password.

## The three detectors

| Detector | Watches | Runs on |
|---|---|---|
| CrowdSec | The door: who is knocking, and how hard. Bans attackers at the firewall. | Agent on `web`, engine on `security`, bouncers on every server |
| Falco | Inside the servers: every program that starts, in every container. | Every server |
| Wazuh | Files and sign-ins: what changed, who came in. Judges every signal and decides what tells a person. | Agents on every server, manager on `security` |

Wazuh is the one place every signal reports to. CrowdSec's bans and Falco's events are sent to it,
so there is one judgment about what is worth waking someone for.

## How a signal becomes a message

1. A detector sees something and reports it to Wazuh on `security`.
2. Wazuh matches it against its rules. Those rules are generated from your lessons (see [tuning](tuning.md)).
3. Below level 10 it is recorded. At 10 and above it goes to **intake**.
4. Intake writes one row to `aegis.alert` and sends to every channel that is switched on, each by
   itself, so one channel being down never stops another.
5. Two rules sit above the rest, at level 13. They trip [the ladder](ladder.md).

## How a setting becomes a rule

1. A person changes a row from the console. The console can write rows and nothing else.
2. The tuning script on `security` notices the request.
3. It renders the three detectors' files, checks the floors, and replays your real examples
   through each detector's own tester.
4. Only if every check passes does it install the files and reload the detectors.

## What can reach what

| From | To | Why |
|---|---|---|
| The internet | `web`, ports 80 and 443 | Your product and the console |
| `web` | `data`, port 5432 | Your product reads and writes its data |
| `web`, `data` | `security`, ports 1514, 8080, 8200, 8480 | Agents report, credentials are fetched, alerts are sent to intake |
| `security` | `web`, `data`, port 22 on the private network | The tuning script installs rule files |
| A person | Everything, through the administration path | SSH, the Vault screen, the Wazuh dashboard; Google sign-in only |

Nothing else is open. The cloud firewall allows nothing inbound to `data` or `security` from the
internet, and each service binds only to the address it is meant to answer on.

## If a server is lost

| Lost | What happens | How it comes back |
|---|---|---|
| `web` | The site is down. Detection, data and credentials are untouched. | One command. It holds no data. |
| `data` | The product cannot save. You are still told, and credentials still work. | The Fail over rung: rebuilt in a second location and restored to the last archived minute. |
| `security` | Detection and credential renewal stop. Running services keep running on what they hold. The outside uptime checks and heartbeats raise the alarm. | Rebuilt from code, plus two offsite copies: Vault's storage and the alert history. |
