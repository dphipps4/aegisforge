# AegisForge

**Attacks contained in seconds. Recovery proven every month.**

Intrusion detection, automatic response and disaster recovery for companies that run servers and
have no security team. AegisForge wires three proven open-source engines (Wazuh, Falco and
CrowdSec) into one response, keeps every credential in Vault behind OpenID Connect sign-in, and
gives you a console simple enough to tune without ever opening a rules file.

> **Status: in development.** It is not yet ready to protect a production system. The detectors,
> the tuning and the alerts run today, on a laptop or beside a product you already run. The full
> three-server installation on Hetzner, the last two rungs of the ladder and the recovery drill are
> not finished. [Where version 1 stands](docs/README.md#where-version-1-stands) lists both, and the
> [roadmap](docs/roadmap.md) says what comes next.

## What it does

1. **Detects** at the door (CrowdSec), inside the server (Falco), and in files and sign-ins (Wazuh).
2. **Stays quiet about your own work.** Every exception that keeps a normal build or deploy from
   raising an alarm is a row in a table, with its reason and a real example. One script turns the
   tables into the three engines' files and proves the result before installing it.
3. **Responds on a ladder:** block, read-only, rotate, fail over. Evidence is saved first. It never
   deletes and never touches a backup.
4. **Tells you** by phone push (ntfy), Slack, and a phone call (Better Stack), each independent.
5. **Proves recovery** with a timed drill every month.

## Try it

[The quick start](docs/quick-start.md) puts the three detectors beside a stand-in product on a
laptop, proves they answer with a drill, and teaches them a first lesson. To add AegisForge to a
product you already run in Docker Compose, it is one `include:` line and one folder of settings:
[add it to your product](docs/add-to-your-product.md).

## Documents

Start with [docs/README.md](docs/README.md). It lists every document in reading order.

## What is in this repository

| Folder | Holds |
|---|---|
| `aegis` | The command. `./aegis help` lists what it does. |
| `examples/` | The quick start's stand-in product, and an example of your own folder of lessons |
| `deploy/` | The compose application, the detectors' images and settings, and the server installers |
| `db/` | The `aegis` tables, the roles and the starter lessons |
| `tune/` | The tuning script: renders the detectors' files, checks the floors, proves and installs |
| `intake/` | Alert intake, the four channels and the watches |
| `ladder/` | The response ladder, rungs 1 and 2 |
| `console/` | The console: seven screens on AdminJS |
| `scan/` | The scanner: a sealed reader of scripts and rule files |
| `ops/` | What `./aegis report`, `trace`, `drill attack`, `index` and `scan` run |
| `infra/` | Terraform for Hetzner Cloud |
| `demo/` | The demonstration product: a small notes board on Postgres |
| `site/` | The website |
| `docs/` | The documents |
| `tests/`, `tools/` | The tests and the cleanliness check |

## Contributing, bugs and security

Bugs and requests: [open an issue](https://github.com/dphipps4/aegisforge/issues). Changes: fork,
then open a pull request; see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability privately, see [SECURITY.md](SECURITY.md).

## License

AegisForge is free software under the [GNU Affero General Public License, version 3](LICENSE),
and no later version (`AGPL-3.0-only`).
You may use it, change it and run it for any purpose. If you offer a changed version to others,
including as a service over a network, you must publish your changes under the same license.

A commercial license is available for companies that cannot accept those terms, and a hosted and
supported offering is planned. Write to us through [aegisforge.dev](https://aegisforge.dev).
