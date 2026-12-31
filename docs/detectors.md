# The three detectors

AegisForge does not write its own detection. It wires together three open-source detectors that
are each good at one thing, pins each to an exact version, and gives them one voice.

| Detector | Watches | Version |
|---|---|---|
| CrowdSec | The door: requests and sign-in attempts | 1.8.1 |
| Falco | Inside the host: what every container does | 0.45.2 |
| Wazuh | Files and sign-ins, and every other detector's signal | 4.14.8 |

Each image is built on the upstream one, pinned by digest, so what was tested is exactly what runs.

## Where each part runs

Each part belongs to a profile of the one compose application. One laptop runs every profile; on
several hosts, each host runs the profiles that fit it. See [configuration](configuration.md).

| Profile | What starts | Where |
|---|---|---|
| `host` | Falco, Falco's forwarder, the Wazuh agent | Every Docker host |
| `edge` | The CrowdSec agent | Every host with a web server |
| `core` | The Wazuh manager, the CrowdSec engine, alert intake | One host |

Nothing connects in to a `host` or `edge` container. Each one calls out to the core host, over the
private network.

## CrowdSec: the door

**What it sees.** The agent reads your web server's log files: `AEGIS_WEB_LOGS` names the folder or
volume. The engine, on the core host, also reads that host's own sign-in log, and hears every agent
through its local API.

**What it does.** It decides a ban: 4 hours for a first offense, 24 hours for a second, a week
after that. A ban is enforced by a bouncer, which is a small program beside the firewall. Without
one, a ban is recorded and told, and stops nobody.

The bouncer is the `ban` profile of the compose application. It is never on by default, because
it is the one service that changes the host: start it on every Linux host that should refuse a
banned address.

```sh
docker compose --profile ban up -d
```

It needs one secret file, `crowdsec-bouncer-key`: a random value of letters and digits, the same
file on every host. The engine registers the bouncer from it, and the bouncer asks the engine for
its decisions with it every ten seconds. `AEGIS_BAN_LAPI_URL` names the engine as the host reaches
it. The bans are kept in two firewall tables of its own, `crowdsec` and `crowdsec6`, on the way in
to the host and on the way to the ports containers publish, so a banned address gets neither SSH
nor a page of your website. It touches no other table and removes its own when it stops.

**What a ban refuses, exactly.** A connection the banned address *opens*. Never the answer to a
connection your host or one of your containers opened itself. This matters because the engine also
holds CrowdSec's community list, some fifteen thousand addresses, and a product that fetches from
other people's servers would otherwise lose every server whose address is on it. CrowdSec's own
rule drops both; the rules here are AegisForge's (`deploy/images/bouncer-start.sh`).

`AEGIS_BAN_PUBLISHED_PORTS` narrows the ban on published ports to the ones you name, as a visitor
dials them: `80,443`. Leave it empty and every published port is covered. Name your website's
ports when another published port must stay open to everyone, for example one your own devices
connect to from addresses you do not choose.

Checked on a real kernel on 2026-12-31 (`tests/live/ban_rules.sh`, which you can run): a banned
address was refused by the host and by the website, another address was not, and a fetch from the
host and from a container behind it to the banned address was answered. The release before this
change refused both of those fetches.

On Docker Desktop the bouncer's "host" is Docker's own virtual machine, not your computer, so the
profile is for Linux hosts. A server set up by the older installer, `deploy/install/agent.sh`,
already has a bouncer installed as a package: do not run both on one host.

**Who is told.** Nobody, for an ordinary ban: the work is already done. Each ban is recorded as
**blocked**. Thirty bans in ten minutes, or any ban for attacking SSH, does tell you.

**If your web server is not nginx.** Set `AEGIS_WEB_LOG_TYPE` to the name CrowdSec gives your log's
format, and `AEGIS_CROWDSEC_COLLECTIONS` to the collections for it. CrowdSec's hub publishes them
for Apache, Caddy, HAProxy and others.

## Falco: inside the host

**What it sees.** What every container on the host does, through a probe in the kernel: programs
starting, protected files being read, shells being opened. It sees every container on the machine,
not only AegisForge's and not only your product's.

**What it does.** It reports, and nothing else. It applies its stock rules, then the rules rendered
from your lessons. A forwarder beside it sends each event at `warning` or above to alert intake;
`AEGIS_FALCO_MINIMUM_PRIORITY` moves that line.

**Who is told.** A shell opened from a keyboard inside a container tells you at once. Most other
events are recorded and tell you only if their level reaches 10.

Falco is the only container given Docker's socket, read-only, and only to learn each container's
name. Without it an alert would carry a container's ID and no name, and a lesson could not tell
your containers apart.

Falco needs about 370 MB of memory for the few seconds it takes to start, then settles near 64 MB.
The compose application allows for the peak. A lower limit does not save memory: it stops Falco
starting.

## Wazuh: files, sign-ins, and the one judgment

**What it sees.** The agent watches the host's settings folder for changes as they happen (`/etc`,
or the folder `AEGIS_WATCHED_ETC` names) and forwards Falco's events from that host.

**What it does.** The manager, on the core host, is the one place every signal reports to.
CrowdSec's bans and Falco's events arrive there too, so there is one judgment about what is worth
waking someone for.

| Level | What happens |
|---|---|
| Below 10 | Recorded |
| 10 and above | Sent to alert intake, which tells the [channels](channels.md) |
| The two ladder rules | The manager has the agent on the data server run [the ladder](ladder.md). From there the ladder needs no other host. |

The search index and its dashboard are optional, and meant to be up only while someone is looking:
`./aegis index up`, then `./aegis index down`. Detection does not need them.

## How the detectors are tuned

You never edit a detector's rules file. Every exception is a lesson, and one script turns the
lessons into the three detectors' files. Each detector then tests the candidate itself, inside its
own container, with its own tester, and only when every one says yes is anything installed. See
[tuning](tuning.md).

The rule files live in one volume that every detector mounts read-only. They are not copied into
the containers: if they were, a container that was recreated would silently restore every false
alarm your lessons had quieted.

## Proving they answer

    ./aegis drill attack

Three harmless probes, one for each detector: a container reads the password file, a file appears
in the watched folder, and sixty probing requests arrive from an address reserved for
documentation. Each detector must answer, or the drill fails and names the silent one. The
[quick start](quick-start.md) runs it.

    ./aegis trace

One harmless marker file, followed from the detector that saw it to the person who was told.

## If a detector is down

| Down | Effect |
|---|---|
| CrowdSec's engine | No new bans. Bans already in a firewall stay until they expire. |
| Falco on one host | What containers do on that host is not seen. Other hosts are unaffected. |
| The Wazuh manager | Nothing is judged, so nothing inside reports and the ladder is not tripped. A ladder that has already tripped still holds, and still releases by itself. Outside uptime checks and missed heartbeats raise the alarm. |
