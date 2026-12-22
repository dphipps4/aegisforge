# Postgres with Vault

Nobody knows a database password in AegisForge, including you. Vault sets each one, hands it to
the one service that needs it, and replaces it on a schedule. This page explains the arrangement
and the two group roles that make the Read-only rung possible. For Vault itself, see [Vault](vault.md).

## The rule

A login role holds no rights of its own. It is a member of a group role, and the group holds the
rights.

```
svc_app  (can log in, no rights)  ──member of──▶  app_rw  (cannot log in, holds the rights)
                                                  app_ro  (cannot log in, may only read)
```

That one indirection is the whole trick. To make the product read-only, AegisForge moves `svc_app`
from `app_rw` to `app_ro` and ends its open sessions. The product reconnects and can read
everything and change nothing.

A setting such as `default_transaction_read_only` would not hold: any session may switch it back.
A membership cannot be restored by the role that lost it.

## The roles

Created by [`db/roles.sql`](../db/roles.sql). None has a password when it is created.

| Login role | Member of | Used by |
|---|---|---|
| `svc_app` | `app_rw` | Your product |
| `svc_console` | `aegis_console_rw` | The console: writes lessons and requests |
| `svc_tune` | `aegis_tune_rw` | The tuning script: reads lessons, writes its own run rows |
| `svc_intake` | `aegis_intake_rw` | Alert intake: writes alerts |
| `svc_ladder` | `aegis_ladder_rw` | The ladder's helper on the security server: records what was done and answers requests from the console |
| `vaultadmin` | none | Vault only. May set passwords for the roles above and nothing else. |

## How Vault is connected

Vault's database engine holds one connection, as `vaultadmin`, over an encrypted connection to the
data server. `vaultadmin` is created once with a password that Vault replaces on first use, so the
password you typed stops working within a minute and exists nowhere after.

Each login role above is a **static role** in Vault: Vault sets its password and replaces it every
seven days (a setting, see [configuration](configuration.md)).

For a person who needs to look at the database, Vault makes a login on request that lasts one hour:

    vault read database/creds/human-ro

## How a service gets its password

1. At start, the service proves itself to Vault with a credential that was delivered wrapped,
   usable once, and bound to that server's address.
2. It reads its database password from Vault into memory.
3. It connects. Nothing is written to disk.

When Vault replaces a password, the old one stops working at once. A timer on each server compares
"when did Vault last rotate this" with "when did this service start", and restarts only the
services that are holding a password older than the rotation.

## What Postgres itself enforces

`pg_hba.conf` on the data server accepts:

- encrypted connections only (`hostssl`), from the private network only;
- each login role only to the database it uses;
- the superuser from nowhere on the network at all.

Everything else is rejected by a final line, so a new role is unreachable until a line is added
for it on purpose.

## The Read-only rung, exactly

```sql
REVOKE app_rw FROM svc_app;
GRANT  app_ro TO   svc_app;
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'svc_app';
```

Release is the same three statements with the groups swapped. The rung runs them on the data
server itself, as the database's own local superuser, which cannot be reached over the network at
all. It needs no password, no other server and no network, so it works even when the network is
the thing under attack.

What a customer sees: pages load, and saving shows "saving is paused". Your product should catch
Postgres error `42501` (insufficient privilege) on a write and show that message; the
demonstration product in `demo/` shows how in a dozen lines.

## Rotating everything at once

The Rotate rung asks Vault to replace every database password now, destroys every service
credential, issues new ones, and restarts each service onto its new credential. Anyone holding an
old password, however they got it, is out. See [the ladder](ladder.md).

## Using this with your own product

See [add it to a product you already run](add-to-your-product.md). In short: create the two group
roles, move your product's rights onto `app_rw`, make its login a member, and let Vault take over
the password.
