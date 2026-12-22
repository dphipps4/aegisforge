# AegisForge documents

Read them in this order the first time. Each is written to be followed cold.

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

## Words used throughout

| Word | Meaning |
|---|---|
| lesson | One row of tuning: a sentence, a match, a reason and real examples |
| ours | An example line of your own normal work. It must stay quiet. |
| neighbor | The attack that looks most like it. It must still raise an alarm. |
| floor | A safety rule that is code, not a setting. It cannot be switched off. |
| rung | One step of the response ladder |
| told | An alert that reached a person, as opposed to one only recorded |
