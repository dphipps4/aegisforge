# Add AegisForge to a product you already run

You have a product on Postgres. This page is what changes on your side.

**The short version:** your servers gain three agents, your Postgres gains a few roles, and one new
server arrives beside them. Your product's code changes in one place: how it gets its database
password. A second, optional change lets it say "saving is paused" politely.

## What you need

- Your application server or servers, and a Postgres 14 or newer you can run SQL on as a superuser.
- A private network between them, or the ability to create one.
- Docker on each server.
- Room for one more server, for the security parts. 8 GB of memory is the comfortable minimum,
  because the alert index lives there.

## Step 1: create the security server

Follow the [quick start](quick-start.md) with this in your settings file:

    existing_product: true

Only the `security` server is created. It comes up with Vault, the Wazuh manager and dashboard, the
CrowdSec engine, ntfy and alert intake.

## Step 2: tell AegisForge about your servers

    ./aegis servers add web  10.0.1.10
    ./aegis servers add data 10.0.1.20

The names are roles, not host names. If you have several application servers, add each as `web`.
Lessons are written against roles, so they keep working when a server is replaced.

## Step 3: install the agents

On each of your servers:

    ./aegis agent install web     # or: data

This installs the Wazuh agent, Falco and the CrowdSec bouncer, and on `web` the CrowdSec agent
that reads your web server's log. It opens no port. Each agent calls out to the security server.

If your web server is not nginx, tell CrowdSec where the access log is and which format it has:
see [the three detectors](detectors.md).

## Step 4: the database roles

Run two files on your Postgres as a superuser:

    psql -f db/schema.sql
    psql -f db/roles.sql

The first adds a schema named `aegis` beside your own tables. It touches nothing of yours. The
second creates the roles.

Then move your product onto the group roles. Suppose your product logs in today as `myapp`, owns
its tables, and has a password in a settings file:

```sql
-- 1. The group that may write, and the group that may only read.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES    IN SCHEMA public TO app_rw;
GRANT USAGE                         ON ALL SEQUENCES IN SCHEMA public TO app_rw;
GRANT SELECT                        ON ALL TABLES    IN SCHEMA public TO app_ro;

-- 2. A new owner that nobody logs in as, so the login role owns nothing.
CREATE ROLE myapp_owner NOLOGIN;
REASSIGN OWNED BY myapp TO myapp_owner;

-- 3. The login keeps its name and gets its rights from the group.
GRANT app_rw TO myapp;
```

Step 2 matters. An owner can always change its own tables, so a login that owns them cannot be
made read-only. After it, `myapp` can do exactly what `app_rw` allows.

Run your migrations as `myapp_owner` from now on (`SET ROLE myapp_owner` in the migration's
connection, with `GRANT myapp_owner TO` whoever runs them).

Then tell AegisForge the login's name:

    ./aegis product set-login myapp

## Step 5: let Vault own the password

    ./aegis vault adopt-role myapp

Vault takes over `myapp`'s password and replaces it. From this moment the password in your
settings file is dead, so change how your product gets it **before** running that command.

The smallest change is at start-up, in any language:

1. Read two small files that AegisForge places in memory on the server (`role_id` and `secret_id`
   under `/run/aegisforge/vault/myapp/`).
2. Exchange them with Vault for a token: `POST /v1/auth/approle/login`.
3. Read the password: `GET /v1/database/static-creds/myapp`.
4. Connect.

If you would rather not touch your code, wrap your start command:

    ./aegis run-with-db-creds -- your-start-command

It does the four steps and sets `PGUSER` and `PGPASSWORD` for your process, in memory.

When Vault rotates the password, AegisForge restarts your service so it picks up the new one. Give
it the service's name:

    ./aegis product set-service myapp.service

## Step 6 (optional): say "saving is paused"

When the Read-only rung is on, a write fails with Postgres error `42501`. Catch that one error
where your product writes, and show a calm message in place of an error page. The demonstration
product in `demo/` does it in a dozen lines.

## Step 7: prove it

    ./aegis drill block
    ./aegis drill read-only
    ./aegis drill rotate
    ./aegis drill recovery

Each runs for real against your servers and writes its result where the console shows it.

## What a fresh install will be noisy about

AegisForge ships quiet for the things every server does: container pulls, health checks, log
rotation, the operating system's own updates. It cannot know your deploy.

Deploy your product once and open **Alerts**. Whatever your deploy raised, press **This is
normal** on each, give the reason, and apply. After that your deploys are quiet, and the attack
that looks most like each one still alarms. See [tuning](tuning.md).

## What does not change

- Your product's tables and queries.
- Your deploys, except that the database password now comes from Vault.
- Your backups. AegisForge adds its own and never touches yours.
