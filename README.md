# AegisForge

**Attacks contained in seconds. Recovery proven every month.**

Intrusion detection, automatic response and disaster recovery for companies that run servers and
have no security team. AegisForge wires three proven open-source engines (Wazuh, Falco and
CrowdSec) into one response, keeps every credential in Vault behind OpenID Connect sign-in, and
gives you a console simple enough to tune without ever opening a rules file.

> **Status: in development.** Version 1 targets three Hetzner servers. See the [roadmap](docs/roadmap.md).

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

Start with [docs/README.md](docs/README.md).

## Contributing, bugs and security

Bugs and requests: [open an issue](../../issues). Changes: fork, then open a pull request; see
[CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability privately, see [SECURITY.md](SECURITY.md).

## License

AegisForge is free software under the [GNU Affero General Public License, version 3](LICENSE).
You may use it, change it and run it for any purpose. If you offer a changed version to others,
including as a service over a network, you must publish your changes under the same license.

A commercial license is available for companies that cannot accept those terms, and a hosted and
supported offering is planned. Write to us through [aegisforge.dev](https://aegisforge.dev).
