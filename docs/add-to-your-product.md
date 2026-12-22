# Add AegisForge to a product you already run

You have a product that runs in Docker Compose. This page is what changes on your side. Nothing of
AegisForge is copied into your repository and you never fork it: you include a published compose
application by its version, and everything that is yours lives in your repository as settings.

**The short version:** one compose file beside your own, one folder of lessons, a few secret
files, and one database named `aegis` in your Postgres. Your product's own compose file does not
change. [The quick start](quick-start.md) is this page worked through on a stand-in product, in
`examples/quick-start/`; every file named below has its example there.

Every command on this page is run by `tests/test_docs.py`, in `examples/quick-start`, which is why
`aegis` is written `../../aegis` here. In your repository it is wherever you keep it.

## What you need

- Docker with Compose 2.20 or newer on each host.
- A Postgres 14 or newer you can run SQL on as a superuser. AegisForge takes a database of its own
  in it and touches nothing of yours.
- About 650 MiB of memory for the three detectors on one host, measured.

## Step 1: a compose file beside your own

Keep it in your repository, for example at `infra/aegisforge/compose.yaml`:

```yaml
include:
  - path: oci://ghcr.io/dphipps4/aegisforge/compose:1.0.0
    env_file: aegisforge.env
```

That is all of AegisForge. It is a second compose project beside your own, so a person who never
starts it never meets it. Until the first release is published, include the two files from a
checkout as `examples/quick-start/compose.yaml` does.

## Step 2: the settings file

`aegisforge.env`, beside that compose file. Every variable has a default and the defaults are a
laptop, so set only what differs. These are the ones a product usually sets:

| Variable | Set it to |
|---|---|
| `AEGIS_HOST_NAME` | what this host is called in what a person is told |
| `AEGIS_WEB_LOGS` | the folder or volume your web server writes its access log to |
| `AEGIS_CONFIG` | your own folder of lessons (step 6). A relative path is read from the folder of the included file, so use a full path |
| `AEGIS_DB_NETWORK` | the Docker network on which AegisForge reaches your Postgres |
| `AEGIS_SECRETS` | the folder of secret files (step 3), when it is not a volume |

No secret goes in this file. [Configuration](configuration.md) lists every variable.

## Step 3: the secret files

AegisForge reads each secret from a file in one folder, mounted read-only. Make them with whatever
already makes your secrets. A service whose file is missing starts anyway and says what it lacks.

| File | What it is | Who reads it |
|---|---|---|
| `tune-db` | a connection string for the login `svc_tune` | the tuning script |
| `intake-db` | a connection string for the login `svc_intake` | alert intake |
| `intake-token` | a random value | intake, and everything that sends it an alert |
| `wazuh-enroll-password` | a random value | the Wazuh manager and every agent |
| `crowdsec-agent-password` | a random value | the CrowdSec engine and every edge agent |
| `crowdsec-bouncer-key` | a random value of letters and digits, only when you use the `ban` profile | the CrowdSec engine and every bouncer |
| `rules-token`, `rules-signing-key` | only when you have more than one host | intake; the tuning script |
| `hook-secret` | only when you use hooks (step 7) | intake |
| `channels/ntfy` and the others | one file for each channel you turn on | intake |

The services that read them run as different users. `examples/quick-start/setup/secrets.sh` makes
them all at random for a laptop and says what it trades away to do that.

## Step 4: the tables

AegisForge keeps its lessons and its alerts in a database named `aegis` in your Postgres. The
tuning image prints the three SQL files, in the order they are run:

```sh
docker compose --profile tune run --rm tune schema
```

Create the database, pipe that into `psql -d aegis` as a superuser, and give the two logins it
creates, `svc_tune` and `svc_intake`, a password each: the ones in the two connection strings of
step 3. Every statement can be run again. `examples/quick-start/setup/tables.sh` is those steps in
fifteen lines.

Then add the network of `AEGIS_DB_NETWORK` to your Postgres container, so the two services can
reach it:

```yaml
services:
  postgres:
    networks: [default, aegis-db]
```

When Vault owns your database passwords, it owns these two as well:
see [Postgres with Vault](postgres-with-vault.md).

## Step 5: start the profiles you want

```sh
docker compose --profile host --profile edge --profile core up -d --build
docker compose --profile tune run --rm tune
```

The second command is the first tuning run. A fresh AegisForge has no lesson installed until one has
run. (`--build` is for a checkout; from a release there is nothing to build.)

One host runs all three profiles. On several hosts the same file is used on each, with different
profiles:

| Host | Profiles | And set |
|---|---|---|
| every host with a web server | `host`, `edge`, `pull` | `AEGIS_MANAGER`, `AEGIS_LAPI_URL`, `AEGIS_RULES_URL` and `AEGIS_INTAKE_URL` to the core host's private address |
| every other host | `host`, `pull` | the same |
| one host, the core | `host`, `core` | `AEGIS_BIND` to its own private address |

Nothing is published on a public address, and no host accepts a connection for tuning: the others
pull the core host's rules, signed, and check them.

Optional profiles: `ntfy` (phone push, if you have no ntfy), `scan` ([the scanner](scan.md)),
`watch` (Vault and drift).

**Bans are decided by the `core` profile and enforced by the `ban` profile.** Without `ban`, a
banned address is recorded and told, and can still reach you. Add `--profile ban` on every Linux
host that should refuse a banned address, with the secret file `crowdsec-bouncer-key` and
`AEGIS_BAN_LAPI_URL` naming the engine. It is not in the commands above because it changes the
host's firewall, which you should choose. See [the three detectors](detectors.md).

Then prove it:

```sh
../../aegis drill attack
```

## Step 6: your own folder

`AEGIS_CONFIG` names a folder in your repository. `examples/consumer-folder/` shows every part.

| Path | What it is |
|---|---|
| `lessons/*.yaml` | your lessons: what is normal for your product, each with its reason |
| `samples/*.json` | a line of yours that must stay quiet, and the look-alike that must still alarm |
| `rules/falco/`, `rules/wazuh/`, `rules/crowdsec/` | detector rules that are yours, including the ones you ran before: your rule numbers, your overrides and your whitelists are kept ([configuration](configuration.md#a-product-that-ran-these-detectors-before)) |
| `settings.yaml` | what your servers and folders are called |
| `rules/scan/` | rules of your own for the scanner |
| `hooks.yaml` | what the response ladder calls in your product when it trips and when it releases |

Prove the folder in your pipeline. It needs no database and no secret:

```sh
docker run --rm -v "$PWD/aegisforge:/config:ro" ghcr.io/dphipps4/aegisforge/tune:edge prove /config
```

A lesson whose file you remove leaves the tables on the next tuning run.

**The first lesson you will need.** A Postgres container with a health check reads the password
file every few seconds, and Falco says so each time. `examples/quick-start/aegisforge/lessons/database.yaml`
is that lesson; change the container's name to yours.

## Step 7: hooks

AegisForge does not know your product. When the ladder trips, it calls the addresses in your
`hooks.yaml`, signed with `hook-secret`, and your product does what only it can do: end its
sessions, revoke its agents' tokens, pause its jobs. A hook that fails is told to a person by name
and never delays the containment. `examples/consumer-folder/hooks.yaml` shows the form.

## The response ladder and your database

The ladder's Read-only and Rotate rungs act on your product's own database login. They arrive with
the servers: each command below says today what it will do, and does nothing.

```sh
../../aegis product set-login myapp
../../aegis vault adopt-role myapp
../../aegis product set-service myapp.service
```

What they need from your database is the same whenever they arrive. Move your product onto the
group roles. Suppose your product logs in today as `myapp`, owns its tables, and has a password in
a settings file:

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
made read-only. After it, `myapp` can do exactly what `app_rw` allows. Run your migrations as
`myapp_owner` from now on.

When the Read-only rung is on, a write fails with Postgres error `42501`. Catch that one error
where your product writes, and show a calm message in place of an error page.

## What a fresh install will be noisy about

AegisForge ships quiet for the things every server does. It cannot know your deploy.

Deploy your product once, then read what it raised:

```sh
../../aegis report --days 1
```

Each thing your deploy raised is one lesson in your folder, with its reason and its two samples.
After that your deploys are quiet, and the attack that looks most like each one still alarms. See
[tuning](tuning.md).

## What does not change

- Your product's compose file, tables and queries.
- Your deploys.
- Your backups. AegisForge never touches them.
