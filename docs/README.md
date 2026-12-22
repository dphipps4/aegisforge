# AegisForge documents

Read them in this order the first time. Each is written to be followed cold.

## Where version 1 stands

AegisForge is in development. The detectors, the tuning and the alerts run today, on a laptop or
beside a product you already run. The full three-server installation is not finished, and each
page that describes part of it says near its top what is built.

| Works today | Planned |
|---|---|
| The three detectors as one compose application, on one host or several | `./aegis up`: creating the servers and starting everything with one command |
| Lessons: the tables, the starter set, your own folder, and the script that renders, proves and installs them | Configuring a new Vault, and connecting Google sign-in to it |
| Signed rules that every other host pulls and checks | The ladder's last two rungs: Rotate and Fail over |
| Bans enforced at the host's firewall, by the `ban` profile | |
| Alert intake and the four channels | The drills of the ladder's rungs, and the timed recovery drill |
| The ladder's first two rungs: Block and Read-only, with hold, release and the maintenance window | |
| The console, the scanner, and the watches on Vault and on drift | |
| `./aegis report`, `trace`, `drill attack`, `index`, `scan`, `check`, `setup` and `render` | Every other `./aegis` command |
| On the data server: `./aegis ladder status`, `release`, `hold` and `window` | The same four from any other machine |

A planned command prints one line saying what it will do and exits with code 3. Nothing is
changed. `./aegis help` lists which commands are which.

Release candidates are published, as pre-releases: the newest is on the
[releases page](https://github.com/dphipps4/aegisforge/releases). Version 1.0.0 is not published
yet. Until it is, put a release candidate's version where a page says `1.0.0`, or start from a
checkout, as the quick start does.

## Start

1. [Quick start](quick-start.md): on a laptop, from nothing to three detectors, a drill and your first lesson.
2. [Add it to a product you already run](add-to-your-product.md): one include, one folder, a few secret files.
3. [What it is and how the parts fit](architecture.md): what runs where, and what talks to what.

## Sign-in and credentials

4. [Google sign-in](google-sign-in.md): the Google Cloud setup, every click named.
5. [Vault](vault.md): what it holds, who may read what, how a service gets its credential.
6. [Postgres with Vault](postgres-with-vault.md): the roles, the rotation, and the two groups that make Read-only possible.

## Detection and tuning

7. [The three detectors](detectors.md): what CrowdSec, Falco and Wazuh each watch, and where each runs.
8. [Tuning](tuning.md): lessons, examples, the floors, and the script that proves and installs them.
9. [Quiet builds](quiet-builds.md): why a deploy raises no alarm, and how that is proved.
9a. [The scanner](scan.md): a sealed reader of scripts and rule files that reports and decides nothing.

## Response and recovery

10. [Alerts and channels](channels.md): ntfy, Slack, Better Stack, email.
11. [The ladder](ladder.md): Block, Read-only, Rotate, Fail over; what trips it; hold and release.
12. [Recovery](recovery.md): backups, the timed drill, failing over and back.

## Reference

13. [Configuration](configuration.md): every setting, every secret file, every profile, and its default.
13a. [Releasing](releasing.md): for the maintainer: the tag, what the workflow signs, what to check.
14. [Behavior](behavior.md): what the system does in each situation, including when a part of it is down.
15. [Roadmap](roadmap.md): Hetzner, then AWS, then Kubernetes on AWS, Google Cloud and Azure.

Two parts carry their own page beside their code: [the console](../console/README.md) and
[alert intake](../intake/README.md).

## Words used throughout

| Word | Meaning |
|---|---|
| lesson | One row of tuning: a sentence, a match, a reason and real examples |
| ours | An example line of your own normal work. It must stay quiet. |
| neighbor | The attack that looks most like it. It must still raise an alarm. |
| floor | A safety rule that is code, not a setting. It cannot be switched off. |
| rung | One step of the response ladder |
| told | An alert that reached a person, as opposed to one only recorded |
