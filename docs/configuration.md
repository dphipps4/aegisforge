# Configuration

Every setting AegisForge reads, where it lives, and its default. There are four places:

| Where | What is in it |
|---|---|
| the settings file | the variables below. Every one has a default, and the defaults are a laptop |
| the secrets folder | one file for each secret. Never in the settings file, never in your repository |
| your own folder | lessons, samples, rule files, hooks. Settings, never code. Nothing in it is a secret |
| the environment of the `aegis` command | where it finds the containers, when their names are not the defaults |

## The settings file

The compose application reads these. Pass them with `env_file:` on your `include:` line, as
`examples/quick-start/aegisforge.env` does. `deploy/compose/aegisforge.example.env` holds every one
with its default, and a test keeps this page and that file the same.


### Where things are published and kept

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_BIND` | `127.0.0.1` | Where a port another host must reach is published: loopback on a laptop, that host's private address on a server. Never a public one. |
| `AEGIS_BIND_ADMIN` | `127.0.0.1` | Where a port for people is published (the manager's API, the console, the dashboard). |
| `AEGIS_PORT_CROWDSEC` | `8080` | The host port the CrowdSec engine is published on. Change it when your product already uses 8080. |
| `AEGIS_PORT_INTAKE` | `8480` | The host port intake is published on. |
| `AEGIS_PORT_WAZUH_EVENTS` | `1514` | The host port agents on other hosts send events to. |
| `AEGIS_PORT_WAZUH_ENROLL` | `1515` | The host port agents on other hosts enroll at. |
| `AEGIS_PORT_WAZUH_API` | `55000` | The host port of the manager's API, for people. |
| `AEGIS_PORT_NTFY` | `8090` | The host port ntfy is published on. |
| `AEGIS_SECRETS` | `aegis-secrets` | The folder, or named volume, of secret files. Mounted read-only at `/run/aegisforge`. |
| `AEGIS_SECRETS_ENV` | `/run/aegisforge/aegisforge.env` | An optional file of secret variables, for the console and the dashboard only. |
| `AEGIS_TLS` | `aegis-tls` | Certificates: a named volume on a laptop, a folder on a server. |
| `AEGIS_TLS_DIR` | `/etc/aegisforge/tls` | The same as a folder. Only the `vault` and `db` profiles, and the `index` profile run from a checkout with your own certificates, read it. |
| `AEGIS_CONFIG` | `./aegisforge` | Your own folder of lessons, samples, rule files and hooks. Unset: nothing of yours is added. A relative path is read from the folder of the included file. |
| `AEGIS_HOST_NAME` | `host` | What this host is called in what a person is told. |
| `AEGIS_VERSION` | `edge` | The released version the images are pulled at. `edge` is the newest release, candidate or final, and moves with each one: name a version to stay on exact bytes. A release resolves every image to a digest. |

### The `host` profile

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_MANAGER` | `wazuh-manager` | The Wazuh manager: its service name on one host, the core host's private address when hosts are split. |
| `AEGIS_AGENT_NAME` | `aegis-host` | This host's name in the manager's list of agents. |
| `AEGIS_WATCHED_ETC` | `/etc` | The settings folder the Wazuh agent watches for changes as they happen. |
| `AEGIS_INTAKE_URL` | `http://intake:8480` | Where Falco's forwarder sends events: intake, by name on the core host, by the core host's address elsewhere. |
| `AEGIS_FALCO_MINIMUM_PRIORITY` | `warning` | Falco events at this priority or above go to intake. |

### The `edge` profile

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_WEB_LOGS` | `aegis-web-logs` | Your web server's log files: the folder or the named volume it writes them to. |
| `AEGIS_WEB_LOG_TYPE` | `nginx` | The format of those logs, as CrowdSec names it. |
| `AEGIS_CROWDSEC_COLLECTIONS` | `crowdsecurity/nginx crowdsecurity/linux` | The CrowdSec collections installed, separated by spaces. |
| `AEGIS_CROWDSEC_AGENT_NAME` | `edge-agent` | This edge agent's name at the engine. |
| `AEGIS_LAPI_URL` | `http://crowdsec:8080` | The CrowdSec engine: by name on one host, the core host's private address on port 8080 when split. |

### The `core` profile

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_CROWDSEC_AGENTS` | `edge-agent` | Every edge agent's name, separated by spaces. The engine registers them by itself. |
| `AEGIS_HOST_LOGS` | `/var/log` | The host's own log folder, for sign-ins to the host itself. |
| `AEGIS_INDEXER_URL` | (empty) | Empty: the manager sends to the `index` profile's indexer when it is up, and nowhere when it is not. Set it only to send to an indexer of your own. |
| `AEGIS_DB_NETWORK` | `aegisforge-db` | The name of the Docker network on which intake and the tuning script reach your Postgres. Add it to your Postgres container. |

### The `ban` profile, on every Linux host that should refuse a banned address

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_BAN_LAPI_URL` | `http://127.0.0.1:8080` | The CrowdSec engine as this host reaches it: its published port on the core host, the core host's private address on port 8080 on any other host. |
| `AEGIS_BAN_PUBLISHED_PORTS` | (empty) | Empty: every published port. Otherwise the ports containers publish on which a banned address is refused, as a visitor dials them: `80,443`. The host's own ports are refused always. A connection the host or a container opened itself is never refused. |

### The `tune` profile

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_TUNE_DETECTORS` | `falco,wazuh,crowdsec` | The detectors the tuning script waits for before it installs. A host that runs only Falco: `falco`. |
| `AEGIS_SCAN_URL` | `http://scan:8490` | Where the tuning script asks the scanner. Empty: it is not asked. |

### The `ladder` profile, on the data server

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_LADDER_TRIGGER` | `/var/lib/aegisforge/ladder-trigger` | Where the agent's container asks the host for the ladder. Set it on the data server after the ladder is installed. Unset, it is a volume nobody watches: a floor rule alerts and nothing is shut. |
| `AEGIS_LADDER_SERVER` | `data` | The name the ladder's messages give this server. This and the two below are used only when neither your folder nor the host has a `ladder.conf`. |
| `AEGIS_LADDER_PRIVATE_CIDR` | `10.0.0.0/16` | The private network the ladder shuts. |
| `AEGIS_LADDER_INTAKE_URL` | `http://127.0.0.1:8480` | Intake, as the data server reaches it. |

### The `pull` profile, on every host that is not the core host

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_RULES_URL` | `http://intake:8480` | The core host's intake, which serves the signed rules. |
| `AEGIS_RULES_PULL_INTERVAL` | `30` | Seconds between asking it for newer rules. |

### The `watch` profile

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_WATCH_VAULT_URL` | (empty) | Vault's address. Empty: the Vault watch is off. |
| `AEGIS_WATCH_VAULT_CA` | (empty) | The certificate authority that signed Vault's certificate, as a file in the container. |
| `AEGIS_VAULT_AUDIT` | `aegis-vault-audit` | Where Vault writes its audit log: a volume or a folder, read-only. |
| `AEGIS_WATCH_DRIFT_ROOTS` | (empty) | The folders checked against the record of the last deploy, as the container sees them. Empty: the drift watch is off. |
| `AEGIS_WATCHED_DEPLOY` | `aegis-watched-deploy` | The folder a deploy owns, seen in the container as `/watched/deploy`. |
| `AEGIS_WATCH_DRIFT_EVERY` | `300` | Seconds between drift checks. |
| `AEGIS_WATCH_INTERVAL` | `60` | Seconds between looks at Vault. |

### The `ntfy` profile

| Variable | Default | What it is |
|---|---|---|
| `NTFY_BASE_URL` | `http://127.0.0.1:8090` | The address your phone uses for ntfy. It must match the phone app exactly. |
| `NTFY_UPSTREAM_BASE_URL` | `https://ntfy.sh` | The relay that lets a self-hosted ntfy wake an iPhone. Empty turns it off. |

### The `index` profile

The Wazuh indexer and dashboard. They run from the published file alone: a first service
(`wazuh-certs-init`) makes a CA and the indexer's, manager's, dashboard's and admin's certificates
into the volume `aegis-tls`, folder `wazuh`, and leaves them as they are when all nine files are
already there. The settings files are written into the file. The dashboard's password sign-in is
the one it starts with; Google sign-in needs a checkout (see below).

```sh
docker compose --profile host --profile edge --profile core --profile index up -d
docker compose --profile index down
```

The first starts everything of a laptop, and the indexer and the dashboard with it. The second removes the indexer's and
the dashboard's containers and the certificate maker's; their state stays in the volumes below.

Start the index with the manager, or restart the manager once after it: the manager finds the
indexer by its name when it starts. State lives in four named volumes: `aegis-wazuh-indexer`
(the alerts), `aegis-wazuh-dashboard` (the dashboard's settings) `aegis-tls` (the certificates) and
`aegis-wazuh-indexer-certs` (the indexer's copy of its own).
To remove all state, remove those four volumes (`docker volume rm`); to make fresh certificates,
remove the folder `wazuh` in `aegis-tls` and start again.

**One password to set before the first start.** The manager sends the index nothing until
`wazuh-manager.env` in the secrets folder holds `INDEXER_PASSWORD`. Out of the box the indexer's
password is the one its image ships with, `admin`, which everybody knows: the dashboard is published
on loopback only for that reason. Change it before you publish it anywhere else, and put the new
ones in `wazuh-manager.env` and `wazuh-dashboard.env` (`INDEXER_PASSWORD`, `DASHBOARD_PASSWORD`,
`API_PASSWORD`).

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_INDEXER_HEAP` | `1536m` | The indexer's Java heap. Its container may use twice that. Lower it on a small machine. |
| `AEGIS_PORT_WAZUH_DASHBOARD` | `5601` | The dashboard's port, on `AEGIS_BIND_ADMIN`. |

### Server-grade profiles (`aegisforge.server.yml`): `console`, `db`, and the `index` with your own certificates

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_DB_HOST` | `postgres` | The console's database host. |
| `AEGIS_DB_SSLMODE` | `verify-ca` | How the console checks the database's certificate. |
| `AEGIS_VAULT_ADDR` | `https://vault:8200` | Vault's address, for the console. |
| `AEGIS_CONSOLE_URL` | `http://127.0.0.1:3000` | The address people open the console at. |
| `GOOGLE_ALLOWED_DOMAIN` | (empty) | The Google Workspace domain whose people may sign in. |
| `POSTGRES_DB` | `app` | The product's database name in the `db` profile. |
| `PGBACKREST_REPO1_SFTP_HOST` | `backups.invalid` | The backup store's host. |
| `PGBACKREST_REPO1_SFTP_HOST_USER` | `aegis-backups` | Its login. |
| `PGBACKREST_REPO1_SFTP_HOST_PORT` | `23` | Its port. |
| `PGBACKREST_REPO1_SFTP_HOST_FINGERPRINT` | `unset` | Its host key's fingerprint. |
| `PGBACKREST_REPO1_PATH` | `/home/aegis-backups` | The folder backups are kept in there. |
| `WAZUH_OIDC_BASE_URL` | `https://127.0.0.1` | The dashboard's address, for sign-in. |
| `DASHBOARD_CONFIG` | `opensearch_dashboards.oidc.yml` | Which dashboard settings file is used. |

### Naming an image outright, in place of the released one

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_IMAGE_FALCO` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_CROWDSEC` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_BOUNCER` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_WAZUH_MANAGER` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_WAZUH_AGENT` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_INTAKE` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_TUNE` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_SCAN` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_CONSOLE` | (empty) | The image to use for that service. |
| `AEGIS_IMAGE_POSTGRES` | (empty) | The image to use for that service. |

## The profiles

| Profile | What starts | Where |
|---|---|---|
| `host` | Falco, Falco's forwarder, the Wazuh agent | once on every Docker host |
| `edge` | the CrowdSec agent | every host with a web server |
| `core` | the Wazuh manager, the CrowdSec engine, alert intake | one host |
| `tune` | the tuning script, run when asked and never resident | the core host |
| `pull` | the puller of signed rules | every host that is not the core host |
| `ladder` | places the response ladder on the host and exits: `docker compose --profile ladder run --rm ladder-install` | the data server, once, and again after a new version. Never on by default: it writes to the host |
| `ban` | CrowdSec's firewall bouncer, which makes the host's firewall refuse a banned address | every Linux host that should enforce bans. Never on by default: it changes the host's firewall |
| `scan` | [the scanner](scan.md) | optional |
| `watch` | the watches on Vault and on drift | optional |
| `ntfy` | phone push | optional; leave it out when you have ntfy already |
| `index` | the Wazuh indexer and dashboard, with certificates of their own making | the core host, while someone looks |
| `vault`, `db`, `console` | Vault, a Postgres, the console | server-grade, in `aegisforge.server.yml` |

Check any set of profiles without starting it:

```sh
docker compose --profile host --profile edge --profile core --profile tune --profile scan --profile watch --profile ntfy --profile pull --profile index config --quiet
```

## The secrets folder

`AEGIS_SECRETS` names it. Each service reads its own files there, read-only, and a service whose
file is missing starts anyway and says what it lacks.

| File | What it holds | Read by |
|---|---|---|
| `tune-db` | a connection string for the login `svc_tune` | the tuning script |
| `intake-db` | a connection string for the login `svc_intake` | intake |
| `intake-token` | the token every sender of alerts presents | intake, the Wazuh manager's alert hook, Falco's forwarder, the watches |
| `wazuh-enroll-password` | what an agent joins the manager with | the Wazuh manager and agents |
| `crowdsec-agent-password` | what an edge agent signs in to the engine with | the CrowdSec engine and agents |
| `crowdsec-bouncer-key` | what a bouncer asks the engine for its bans with: letters, digits and `+ / = _ -` | the CrowdSec engine; the bouncer of the `ban` profile |
| `rules-token` | the token a pulling host presents | intake; the puller |
| `rules-signing-key`, `rules-signing-key.pub` | an OpenSSH key pair (`ssh-keygen -t ed25519`). The private half only on the core host | the tuning script; the puller |
| `hook-secret` | what your product checks a hook's signature with | intake |
| `channels/ntfy`, `channels/slack`, `channels/betterstack`, `channels/email` | one file for each channel that is on; see [channels](channels.md) | intake |

The readers run as different users, so a file must be readable by the one that reads it: the
manager's alert hook runs as `wazuh`, Falco's forwarder as uid 1234, intake as uid 10001, the
tuning script as uid 10002.

## Your own folder

`AEGIS_CONFIG` names it. `examples/consumer-folder/` shows every part.

| Path | What it is |
|---|---|
| `lessons/*.yaml` | your lessons. Each is loaded into the tables by its slug, and a lesson whose file is removed leaves them |
| `samples/*.json` | samples for a lesson or for one of your Wazuh rule files, and replays; or a set (below) |
| `rules/falco/*.yaml` | your own Falco rules, macros and lists, and your changes to stock rules |
| `rules/wazuh/*.xml` | your own Wazuh rules, any id Wazuh keeps for custom rules (100000 to 120000) |
| `rules/crowdsec/scenarios/*.yaml` | your own CrowdSec scenarios |
| `rules/crowdsec/whitelists/*.yaml` | your own whitelist parsers: requests CrowdSec must never ban |
| `rules/crowdsec/acquis/*.yaml` | your own acquisition files: which logs CrowdSec reads |
| `rules/crowdsec/profiles.yaml` | your own remediation profiles, in place of ours. A profile may name our notifier, `aegis_intake`, or one of yours |
| `rules/crowdsec/notifications/*.yaml` | your own notifiers, of the type `file`, for a profile of yours to name |
| `settings.yaml` | what your servers and folders are called: `hosts`, `data_dir`, `product_dir` |
| `rules/scan/*.yaml` | your own rules for the scanner |
| `hooks.yaml` | what the ladder calls in your product on a trip and on a release |
| `ladder.conf` | the ladder's settings on the data server, as `NAME=value` lines: the private network it shuts, what stays open. The `ladder` profile puts it in place |

A file placed anywhere else under `rules/` is named and refused.

### A product that ran these detectors before

Bring the files as they are. Nothing has to be renumbered or rewritten first.

- **Your Wazuh rule numbers are kept.** A number is a rule's identity. A lesson of ours that carries
  one of your numbers stands aside, because your rule of that number is that rule. A floor is the
  exception: the response ladder trips on a floor's number, so the floor stays and your copy of it is
  left out.
- **Your Falco files may change stock rules:** an appended condition, an exception, an override. What
  a rule file may never do is switch a rule off; that is a lesson, with its reason.
- **Your CrowdSec whitelists, profiles and acquisition files** each have a place above.
- **`settings.yaml`** says what the floors cannot guess. They are written for a data server called
  `data` that keeps its data in `/mnt/aegis-data`, and for a product installed in `/opt/aegisforge`:

      hosts: {data: db-1, web: web-1}
      data_dir: /srv/data
      product_dir: /opt/product

Nothing changes unseen. The proof prints one `NOTE` line for every stock rule a file of yours changes,
every rule of yours a floor stands in for, and every lesson of ours that stands aside.

### A set of samples

For your own Wazuh rule files, one object in `samples/`, each list named for what its lines must do:

| List | Each entry | Replayed by |
|---|---|---|
| `fires`, `lines` | `line`, and the `rule` and `level` it must reach | Wazuh's own rule tester |
| `silent` | `line`; no rule may take it | Wazuh's own rule tester |
| `bursts` | `line`, `count`, and the `rule` and `level` the last one must reach; one short must not | Wazuh's own rule tester, before any other line |
| `syscheck` | `agent`, `sid`, `file`, `changed_attributes`, `rule`, `level` | in Python, in the order Wazuh tries a parent's children |
| `rootcheck` | `agent`, `full_log`, `rule`, `level` | in Python |

`rule_file` names the file in `rules/wazuh/` the set is for; it may be left out.

Prove the folder with no database and no secret:

```sh
docker run --rm -v "$PWD/aegisforge:/config:ro" ghcr.io/dphipps4/aegisforge/tune:edge prove /config
```

## The `aegis` command

`report`, `trace`, `drill attack`, `index` and `scan` read the containers through Docker, on the host
that runs them. Each name below is a setting with a default; set one only when yours differs.

| Variable | Default | What it is |
|---|---|---|
| `AEGIS_MANAGER_CONTAINER` | `aegis-wazuh-manager` | the Wazuh manager |
| `AEGIS_AGENT_CONTAINER` | `aegis-wazuh-agent` | the Wazuh agent |
| `AEGIS_FALCO_CONTAINER` | `aegis-falco` | Falco |
| `AEGIS_CROWDSEC_CONTAINER` | `aegis-crowdsec` | the CrowdSec engine |
| `AEGIS_CROWDSEC_AGENT_CONTAINER` | `aegis-crowdsec-agent` | the CrowdSec edge agent |
| `AEGIS_INTAKE_CONTAINER` | `aegis-intake` | intake |
| `AEGIS_SCAN_CONTAINER` | `aegis-scan` | the scanner |
| `AEGIS_WATCHED_ETC` | read from the agent's container | the watched settings folder, as this host sees it |
| `AEGIS_WEB_LOGS` | read from the edge agent's container | the web-log folder or volume, as this host sees it |
| `AEGIS_FALCO_EVENTS` | `/var/log/aegisforge/falco.json` | the file Falco writes its events to, inside its container |
| `AEGIS_DRILL_WAIT` | `300` | seconds a detector has to answer a probe |
| `AEGIS_COMPOSE` | `docker compose` | the compose command of this host's AegisForge, for `aegis index` |

```sh
../../aegis help
```
