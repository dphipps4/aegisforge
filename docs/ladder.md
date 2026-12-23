# The ladder

When something is truly wrong, AegisForge responds in steps, and climbs only as far as it must.

| Rung | What it does | By default |
|---|---|---|
| 1 Block | Cuts every path into the data server from the private network except the one your product uses to reach its database. Your site keeps running. | Automatic |
| 2 Read-only | Your data can be read and cannot be changed. Customers are still served; saving waits. | Automatic |
| 3 Rotate | Replaces every credential at once. | Asks you first |
| 4 Fail over | Rebuilds the data server in a second location and moves the product to it. | Asks you first |

> **Where version 1 stands.** Rungs 1 and 2, hold, release and the maintenance window are built
> and tested: they are one script, `ladder/aegis-ladder`, which runs on the data server. On the
> data server, `./aegis ladder status`, `release`, `hold` and `window` run it today. From any
> other machine they are planned, as are rungs 3 and 4 and the `./aegis drill` commands of the
> rungs: each prints one line saying what it will do and exits with code 3.

## Putting it on the data server

The ladder is a program of the host, not a container: it edits the host's firewall, arms the
host's own timer, and has to release even while Docker restarts. You do not need a checkout to
install it. On the data server, from the same compose file as everything else:

    docker compose --profile ladder run --rm ladder-install            # install, or install again
    docker compose --profile ladder run --rm ladder-install remove     # release, then take it out

It places `/usr/local/sbin/aegis-ladder`, its settings (`ladder.conf` from your own folder when it
has one), and a small watcher in the host's systemd. Then set
`AEGIS_LADDER_TRIGGER=/var/lib/aegisforge/ladder-trigger` for that host and start the `host` profile
again. When a floor rule fires, the agent's container leaves one empty file in that folder; the
host's watcher sees it and runs the ladder. The agent's container can do nothing else to the host.
After that, `aegis-ladder status`, `hold`, `release` and `window` work on the data server as below.
It needs a Linux host with systemd. Removing it releases first, so the firewall is as it was, and
leaves your settings and the saved evidence.

Three promises hold on every rung:

- **Evidence first.** Before anything is changed, the state of the server is saved and copied offsite.
- **Contain, never destroy.** Nothing is deleted. No backup is touched.
- **Bounded.** The automatic rungs release themselves after at most 30 minutes unless a person
  holds them. 30 is a ceiling in the code; a larger number written by hand is treated as 30.

## What trips it

Two rules, and only two. They are floors: they cannot be switched off or quieted.

| Trigger | Why it is never normal |
|---|---|
| A file changes in the SSH keys folder or the secrets folder on the data server | No deploy writes there. A new key is how an attacker stays. |
| A burst of failed SSH sign-ins to the data server from inside the private network | Nothing inside your own network should be guessing passwords. It means another server is already taken. |

Everything else, however alarming, tells you and waits for you. A shell in a container, a ban
surge, a changed system file on `web`: you are told, and the ladder stays where it is.

## Rung 1: Block

In order, on the data server:

1. Save evidence: running programs, open connections, containers, recent sign-ins, the last hour
   of the system log, and the alert history. Copy it offsite.
2. Add a firewall chain that drops everything arriving from the private network, with three
   exceptions: connections already open, the administration path, and the one address and port
   your product uses to reach its database (the `KEEP_OPEN` setting). The same chain is applied to
   ports that containers publish, which the ordinary input path would miss.
3. Ask Vault to revoke every short-lived database login.
4. Tell every channel. Better Stack phones.
5. Arm the release timer.

Your product keeps working. Remote shells, the other databases' ports, and every other way from
another server into this one are shut. If an attacker is on the web server, the only thing they
can still reach here is the product's own database login, and rung 2 deals with that.

**Once tripped, it does not depend on the security server.** The Wazuh manager judges the two
triggers and has the agent on the data server run the ladder. From there the script, its settings
and its timer are all local to the data server. If the network is the thing under attack, the rung
still runs and still releases.

## Rung 2: Read-only

Moves the product's database login from the writing group to the reading group and ends its open
sessions. The exact statements are in [Postgres with Vault](postgres-with-vault.md).

Released together with rung 1.

## Rung 3: Rotate

One command, or one button:

1. Vault replaces every database password.
2. Every service credential is destroyed and a new one issued.
3. Each service is restarted onto its new credential, one at a time.

It cannot be undone and does not need to be. It asks first because it restarts your product.

## Rung 4: Fail over

1. A new data server is created in the second location, from an image that already holds every
   container.
2. Postgres is restored from the offsite archive to the last minute received.
3. Fresh credentials are issued for it.
4. The web server is pointed at it.

Failing back is the same steps in the other direction. See [recovery](recovery.md) for the timed
drill that proves this monthly.

## Your four choices during an incident

The Ladder screen shows the state, the clock, and four buttons.

| Button | Command | When |
|---|---|---|
| It was a false alarm. Release now | `./aegis ladder release` | You looked, and it was your own work |
| It is real. Hold it | `./aegis ladder hold` | Stops the release timer. Stays contained until you release. |
| Rotate every credential | `./aegis ladder rotate` | Someone may hold a password |
| Fail over | `./aegis ladder failover` | The server itself cannot be trusted |

When the timer releases a rung by itself, the message says plainly that this is **not** an
all-clear. Nobody looked. It only means the limit was reached.

## Planned work on the data server

If you are about to do something that would trip a trigger, such as replacing an SSH key, open a
window first:

    ./aegis ladder window 20

For 20 minutes (120 at most) the triggers alert but do not trip. Every channel is told when the
window opens and when it closes. A window cannot be opened while the ladder is already tripped.

## Settings

Each rung's row in `aegis.ladder_setting`, changed from the Ladder screen:

| Setting | Values |
|---|---|
| `mode` | `automatic` or `ask` |
| `release_minutes` | 1 to 30 |

## If something goes wrong with the ladder itself

| Situation | What happens |
|---|---|
| A step of rung 1 fails | The remaining steps still run. No step can abort the rest. |
| The release timer cannot be armed | Every channel is told at once, at the highest priority, because the hold is now unbounded. |
| A channel is down | The others still deliver. The rung does not wait for any of them. |
| The data server restarts while contained | The firewall chain is gone and the marker is in memory, so it comes back released. This is on purpose: a server must never come up locked with nobody able to reach it. |

## Drills

    ./aegis drill block
    ./aegis drill read-only
    ./aegis drill rotate
    ./aegis drill recovery

Each trips the rung for real on your servers, checks what it should have done, releases, and
writes a row to `aegis.drill_result`. Run them after installing and after any change to the ladder.
