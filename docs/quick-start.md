# Quick start: AegisForge on a laptop

From nothing to three detectors watching a product, a drill that proves they answer, and your first
lesson. The product here is a stand-in: one Postgres, in `examples/quick-start/`. AegisForge is added
to it the way you would add it to yours, with one `include:` line and one folder of settings.

**You need** Docker with Compose 2.20 or newer, on Linux or Docker Desktop, and about 1 GB of memory
free for it. Measured on a Mac with Docker Desktop: the nine containers of this page use about
650 MiB, and the second command below takes under a minute once the images are built.

Every command on this page is run, in this order, by `tests/test_docs.py`.

## 1. Get it

```sh
git clone https://github.com/dphipps4/aegisforge.git
cd aegisforge/examples/quick-start
```

Everything below is typed in that folder.

## 2. Secrets and tables, once

```sh
docker compose run --rm setup
```

It starts the product's Postgres and does two things AegisForge needs from you:

- **A few secret files**, each a random value, in a volume. Nothing is printed.
- **Its tables**, in a database of their own named `aegis` inside your Postgres, with the starter
  lessons and one password for each of its two logins.

It ends with one line: `tables: 8 Falco, 26 Wazuh and 6 CrowdSec starter lessons are in the database aegis.`
Run it again and nothing changes.

## 3. Start the detectors

```sh
docker compose --profile host --profile edge --profile core up -d --build
```

| Profile | What starts | What it watches |
|---|---|---|
| `host` | Falco, the Wazuh agent | what every container on this machine does; changes to a settings folder |
| `edge` | the CrowdSec agent | a web server's log files |
| `core` | the Wazuh manager, the CrowdSec engine, alert intake | it takes what the others see and decides who is told |

`--build` is for a checkout. From a release the images are pulled and there is nothing to build.

## 4. Install the lessons

A fresh AegisForge has no lesson installed. A tuning run reads the lessons from the tables, writes
each detector's files, has each detector test them with its own program, and only then installs.

```sh
docker compose --profile tune run --rm tune
```

It ends with `run <id>: installed`. If a proof fails, nothing is installed and it says which one.

## 5. Prove the detectors answer

```sh
../../aegis drill attack
```

Three harmless probes: a container reads the password file, a file appears in the watched folder,
and sixty probing requests arrive from an address reserved for documentation. Each detector must
answer, or the drill fails and names the silent one:

    PASSED: every detector answered.

It removes its file and lifts its own ban.

## 6. See what was seen

```sh
../../aegis report --days 1
```

Plain sentences: what each detector saw, what was stopped, and who was told. On this page nobody is
told yet, and the report says so. [Alerts and channels](channels.md) turns on a phone push, Slack
or a call; each is one secret file.

Falco watches every container on the machine, not only this example's. If you run others, you will
see theirs here too.

## 7. Your first lesson

The example already carries one, in `aegisforge/lessons/database.yaml`. A Postgres container's
health check looks its user up in the password file every few seconds. Before step 4 that was an
alarm every five seconds from a thing that is yours and harmless. The lesson quiets that program in
that container and nothing else, and its sample proves that any other program reading the file
there still alarms.

That folder, `aegisforge/`, is the part of AegisForge that lives in your repository. Change a
lesson in it, then prove the folder, ask for a run, and run it:

```sh
docker run --rm -v "$PWD/aegisforge:/config:ro" ghcr.io/dphipps4/aegisforge/tune:edge prove /config
docker compose exec -T postgres psql -U postgres -d aegis -c "insert into aegis.tuning_run (asked_by) values ('me')"
docker compose --profile tune run --rm tune
```

The first command is the one to put in your pipeline. It needs no database and no secret, and it
fails when a lesson quiets more than it says. In a full install the console asks for the run; here
the second command does.

## 8. Optional: the scanner

A sealed container that reads a script and says what it found. It has no route out and decides
nothing. See [the scanner](scan.md).

```sh
docker compose --profile scan up -d --build scan
../../aegis scan ../../ladder
```

## 9. Stop

```sh
docker compose --profile host --profile edge --profile core --profile scan down
```

Everything it learned stays in its volumes, and step 3 brings it back as it was.

## Next

- [Add it to a product you already run](add-to-your-product.md): the same steps against your own compose file.
- [Configuration](configuration.md): every setting and every secret file.
- [Tuning](tuning.md): lessons, samples and the floors.
