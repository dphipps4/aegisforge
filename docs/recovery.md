# Recovery

A backup nobody has restored is a hope. AegisForge's promise is narrower and can be tested: the
data server can be rebuilt in a second location from an offsite copy, and a drill times it every
month.

> **Where version 1 stands.** This page is about a full installation, where AegisForge runs the
> Postgres: the `db` profile in `deploy/compose/aegisforge.server.yml`. Continuous archiving to an
> offsite, encrypted repository is built (`deploy/config/pgbackrest.conf`), and so is the
> console's Recovery screen. The scheduled full backup, the Fail over rung and
> `./aegis drill recovery` are planned. Until a drill has run on your servers, any figure for
> recovery time is a guess, and the console says so.
>
> If you added AegisForge to a product that keeps its own Postgres, your backups stay yours.
> AegisForge never touches them.

## What is backed up

| What | How | Where |
|---|---|---|
| Postgres: your data and the `aegis` schema | pgBackRest: full backups, and every change in between | An SFTP server offsite |
| Evidence the ladder saves | Copied before anything is changed | An offsite destination you name |
| Vault's storage | An offsite copy | Offsite |
| The alert history | An offsite copy | Offsite |

Everything else is rebuilt from code. The `web` server holds no data at all.

AegisForge adds its own backups and **never writes to, moves or removes yours**.

## How little can be lost

Postgres hands every completed segment of its change log to pgBackRest, and is made to complete
one at least every five minutes. Each segment goes offsite as it is finished. So a restore replays
to within minutes of the loss, not to last night.

Sending is asynchronous: if the offsite server is slow or unreachable, the database does not wait
for it. Segments queue on the data server and are sent when it returns.

## How the offsite copy is protected

- **Encrypted before it leaves.** The repository is encrypted with a passphrase it never sees. The
  passphrase reaches the database's container from the secrets folder and is never in an image or
  a settings file.
- **The destination is pinned.** The SFTP server's host key fingerprint is a setting
  (`PGBACKREST_REPO1_SFTP_HOST_FINGERPRINT`). A
  server impersonating it is refused, loudly, and receives nothing.
- **A second layer you should turn on.** pgBackRest must be able to delete old backups in order to
  expire them, so a stolen key could delete them too. If your offsite storage offers snapshots (a
  Hetzner Storage Box does), switch them on: yesterday's snapshot still holds what today's
  attacker removed.

**Keep the passphrase somewhere that does not depend on these servers.** Without it every backup
is noise. It lives in the encrypted file `./aegis setup` makes, so back up that file and its `age`
key.

Eight full backups are kept, with the changes between them.

## Failing over

The Fail over rung, on your word:

1. A new data server is created in the second location, from an image that already holds every
   container.
2. Postgres is restored from the offsite repository to the last minute received.
3. Fresh credentials are issued for it.
4. The web server is pointed at it.

The second location must differ from the first, and must share its network zone so that the
private addresses still work. On Hetzner the defaults are Falkenstein, with Nuremberg as the
second.

Failing back is the same four steps in the other direction.

## The drill

    ./aegis drill recovery

It rebuilds the data server in the second location from the offsite copy, with a stopwatch on each
stage, and fails if the whole takes more than 300 seconds. The result is a row in
`aegis.drill_result`, with the time for each stage, shown on the console's Recovery screen. The
drill can also be started from that screen.

Run it after installing, and monthly. Give the scheduled drill a heartbeat, so that a drill that
silently stops running raises an alarm by itself. See [alerts and channels](channels.md).

## If a server is lost

| Lost | How it comes back |
|---|---|
| `web` | Rebuilt from code. It holds no data. |
| `data` | The Fail over rung: rebuilt in the second location and restored to the last archived minute. |
| `security`, the core host | Rebuilt from code, plus the offsite copies of Vault's storage and the alert history. Then unseal Vault: see [Vault](vault.md). |
