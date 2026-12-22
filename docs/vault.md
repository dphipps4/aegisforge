# Vault

Vault holds the credentials of a full AegisForge installation and owns every database password. It
runs on the core host, because it must survive an attack on the others: if the data server is lost
or locked, you can still rotate every password.

> **Where version 1 stands.** You do not need Vault to run the detectors: the
> [quick start](quick-start.md) and [adding AegisForge to your product](add-to-your-product.md)
> read each secret from a file. Vault is one of the server-grade profiles
> (`deploy/compose/aegisforge.server.yml`), run from a checkout. Its container and its settings
> file are there, the watch on it works, and the ladder revokes its database logins on a trip. The
> step that configures a new Vault (sign-in, policies, the database engine) arrives with
> `./aegis setup sign-in`, which is planned, as are `./aegis vault unseal` and
> `./aegis vault adopt-role`. If you already run Vault, leave the `vault` profile out and use yours.

## What it holds

| What | Where in Vault | Who reads it |
|---|---|---|
| Each database login's password | The database engine, one static role for each login | The one service that logs in with it |
| Short-lived database logins for people | The database engine, `database/creds/` | The person who asked, for one hour |
| The Google client secrets | Vault's own sign-in settings | Vault |
| Each service's own credential | AppRole | The installer, which delivers it wrapped and usable once |

Vault does not hold the secrets you typed into `./aegis setup`. Those stay in the encrypted file on
your own machine.

## Who may read what

People sign in through Google and receive one of two roles. See [Google sign-in](google-sign-in.md).

| Role | Who it is for | What it can do |
|---|---|---|
| `operator` | Day-to-day | Issue service credentials, read settings. Cannot read stored secrets, cannot unseal or seal. |
| `admin` | Rarely | Change policies and roles. Lasts one hour. |

A service can read its own database password and nothing else. A person who needs to look at the
database asks Vault for a read-only login that lasts one hour:

    vault read database/creds/human-ro

Nobody, including you, ever knows a service's database password.

## How a service gets its credential

1. Two small files are placed in memory on the host, under `/run/aegisforge/vault/<login>/`:
   `role_id` and `secret_id`. The credential was delivered wrapped, usable once, and bound to that
   host's address.
2. At start, the service exchanges them for a token: `POST /v1/auth/approle/login`.
3. It reads its password: `GET /v1/database/static-creds/<login>`.
4. It connects. Nothing is written to disk.

The demonstration product does this in about fifteen lines: see `vault_login` in `demo/app.py`.

Vault replaces each database password every seven days. How a running service picks up the new one
is described in [Postgres with Vault](postgres-with-vault.md).

## Where it listens

Port 8200, published on the address `AEGIS_BIND` names: loopback on a laptop, the core host's
private address on a server. It is never published on a public address, and every connection uses
TLS. People reach it over the administration path.

## Sealing and unsealing

Vault starts sealed: it holds its storage and cannot read it. On Hetzner there is no key service to
hold the unseal key, so the key is never on the host's disk and you deliver it into memory:

    ./aegis vault unseal

**A restart of the core host needs you once.** That is version 1's known limit. While Vault is
sealed, services that are already running keep running on what they hold; a service that restarts
cannot fetch its credential until Vault is unsealed. Version 2 removes the limit: on AWS, Vault
unseals itself through the cloud's key service. See the [roadmap](roadmap.md).

## The watch on Vault

No detector sees inside Vault, so the `watch` profile looks at it once a minute. Set
`AEGIS_WATCH_VAULT_URL` to turn it on.

| It sees | You are |
|---|---|
| Vault is sealed, or its container restarted | Phoned |
| Its request rate, or its rate of refusals, is far from normal | Told |
| Its memory is near its limit | Told |

From the audit log it reads a count for each minute and nothing else: never a path, a token or a
body.

## What the ladder does to it

When the ladder trips, it ends every short-lived database login Vault has handed out, so a stolen
one stops working now and not at the end of its lease. It does this with a credential that can do
nothing else. Your product asks Vault for a new login on its next query, so the cost is one
reconnect. See [the ladder](ladder.md).

## Storage and the audit log

- Vault's storage is a volume on the core host. An offsite copy of it is one of the two things
  needed to rebuild that host; the other is the alert history.
- Every request is written to an audit log. The log is kept beside the secrets folder and never
  inside it: a Wazuh rule watches the secrets folder for any change, and a log that changes on
  every request must not live under it.

## If Vault is down

| Situation | What happens |
|---|---|
| Vault is sealed or stopped | Running services keep running. A restarted service cannot start. Credentials are not rotated. The watch phones you. |
| The core host is lost | The same, and detection stops. Outside uptime checks and missed heartbeats raise the alarm. See [behavior](behavior.md). |
