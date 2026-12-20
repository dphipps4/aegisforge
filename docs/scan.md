# The scanner

A container that reads a script or a rule file and says what it found. It reports and decides
nothing: a finding is a line for a person to look at, and nothing is blocked. It is optional and off
by default.

## Why it is sealed

A tool that reads a hostile file should not be able to do harm if the file wins. So the scanner has
no secret, no data volume, a read-only disk with one scratch folder held in memory, every capability
dropped, a memory limit, and a network with no route out. It publishes no port.

## Start it and use it

```sh
docker compose --profile scan up -d --build scan
../../aegis scan ../../ladder
```

(`--build` is for a checkout; from a release the image is pulled.) The scanner loads its rules for
about nine seconds before it listens, and a scan asked for in that time waits for it.

`aegis scan PATH` reads one file or every script in a folder: shell, Python, YAML, XML, JSON,
JavaScript and TypeScript, told apart by the file's ending or its first line. A file never leaves
the host, and the scanner writes nothing down but counts.

| Exit code | Meaning |
|---|---|
| 0 | every file was read and nothing was found |
| 1 | something was found; each line names the file, the line and the rule |
| 2 | a file could not be read, or the scanner is not running. This is never "clean" |

## What it looks for

Six things a hostile or careless script does on a server (`scan/rules.yml`):

| Rule | What it finds |
|---|---|
| `fetch-and-run` | fetches something from the network and runs it in the same line |
| `detector-off` | turns a detector or the audit log off |
| `privileged-file-write` | writes to the sudoers file or an authorized keys file |
| `world-writable` | makes a file or folder writable by everyone |
| `decode-and-run` | decodes hidden text and runs it |
| `opens-listener` | opens a port and waits for a connection |

Each rule has an example it must find and one it must leave alone, in `scan/examples/`. The rules
are regular expressions: they read every kind of file alike and find a command hidden in a string,
and they do not follow a value from one line to the next.

## Your own rules

Put rule files in semgrep's format in `rules/scan/` of [your folder](add-to-your-product.md).
`examples/consumer-folder/rules/scan/product.yaml` is one. A file the engine cannot load is left out
and named; the others still read.

## The tuning run asks it

Before a tuning run installs, it asks the scanner to read each file it is about to install. What
the scanner says is one entry in the run's checks. The install goes on whatever it says, and with
the scanner off the entry says the files were not read.

## What it found in AegisForge itself

Two lines, both true: an installer for a server and a server's first boot each run a vendor's
installer straight from the network. They are written down with their reasons in
`scan/known-findings.yaml`, and a test fails on any finding that is not in that file.
