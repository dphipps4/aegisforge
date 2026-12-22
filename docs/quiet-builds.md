# Quiet builds

A developer pushing a build must wake nobody. This page explains why that holds in AegisForge and
how you can prove it on your own servers.

It holds for three reasons, in this order. None of them is a list of trusted addresses.

## 1. The build never touches a server

A release is published by GitHub Actions and signed with the workflow's own identity. Each server
runs a small **puller**. Once a minute it reads which image versions are wanted, checks each
signature names this repository's release workflow, and only then installs. The workflow is
`.github/workflows/release.yml`; the puller is `deploy/install/puller.sh`.

So from a detector's point of view, a release is one known local program doing a known set of
things. There is no inbound connection to mistake for an attack, no deploy key to steal, and no
build-system address to trust.

An image that is unsigned, or signed by any other workflow, is refused. The old one keeps running
and you are told.

## 2. The installer is written to be quiet

Most deploy noise is self-inflicted. These habits remove it at the source:

| Habit | What it removed in production |
|---|---|
| Copy by checksum, so an unchanged file is never rewritten | 1,923 file-change alerts a month |
| Write a file only when its content differs | 233 alerts on one script alone |
| Mark the deploy as in progress, so the drift check waits | A false "unexplained file change" on every deploy |
| One SSH session per server, not one per step | Two accidental trips of the ladder, from our own bursts of sessions |

If you write your own deploy steps, follow the same four habits and most of your noise never
exists.

## 3. What is left is a lesson with a neighbor

Some noise cannot be removed at the source: a container pull, the container runtime's own setup
process, a health check that reads a protected file. Each of these is a row in the starter set,
matched by program and command line, with the attack beside it that must still alarm.

One of them was learned the hard way. On GitHub's runners the container runtime's setup process
has a different name than elsewhere. The first exception for it was written against the parent
process, and it hid the very thing the rule exists to catch: a shell opened inside the container.
The neighbor example caught it. That is why every lesson has one.

## Proving it

    ./aegis drill quiet-builds

This drill is planned: today the command prints one line saying what it will do and exits with
code 3. When it lands, it runs ten releases in a row against your servers and then a staged
attack, and it fails in either direction:

| It fails if | Because |
|---|---|
| Any release tells a person, or trips the ladder | Builds are not quiet |
| The staged attack does not raise every expected alert | Quiet was bought by blindness |

The staged attack is three things: a shell opened in the web container, a changed file in the keys
folder (inside a maintenance window, so the ladder is observed but your data server is not
contained), and a burst of wrong passwords at the sign-in page.

The result is a row in `aegis.drill_result`, shown on the console's Home screen.

## When your own deploy is noisy

AegisForge cannot know what your deploy does. Deploy once, open **Alerts**, and press **This is
normal** on what your deploy raised. See [tuning](tuning.md). Then run the drill above.
