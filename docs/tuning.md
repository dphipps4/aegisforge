# Tuning

Security tools are abandoned because they are noisy, and they are noisy because nobody has time to
write their rules. AegisForge's answer is one idea:

**A lesson is a row, never an edit.** Everything that keeps your own work from raising an alarm
lives in a table, with its reason. One script turns the tables into the three detectors' files,
proves the result against real example lines, and only then installs it.

You will rarely need more than one button, **This is normal**. The rest of this page is what
happens behind it.

Lessons that belong to your product can also live in your own repository, as files in the folder
`AEGIS_CONFIG` names. They are loaded into the same tables and held to the same floors and proofs.
See [add it to a product you already run](add-to-your-product.md).

## A lesson

One row in `aegis.falco_tuning`, `aegis.crowdsec_tuning` or `aegis.wazuh_tuning`.

| Field | What it holds |
|---|---|
| `title` | A sentence a person would say: "Our deploy wiping its old settings file is normal" |
| `kind` | `quiet`, `level`, `threshold`, `switch` or `trust` (below) |
| `match` | Structured fields that say exactly what this is about. Never free text. |
| `action` | What to do on a match |
| `reason` | Why. Required. The next person needs it. |
| `seen_count`, `seen_period` | How often it fired before it was quieted |
| `floor` | A safety lesson. It cannot be switched off. |
| `enabled` | The switch |

### The five kinds

| Kind | Means | Example |
|---|---|---|
| `quiet` | This exact thing is our own work | The database's health check reading a protected file |
| `level` | Alarm louder or softer than the stock rule | A shell at a keyboard in a container tells you at once |
| `threshold` | How many, in how long, before a person is told | 30 bans in 10 minutes |
| `switch` | A whole rule on or off | |
| `trust` | A request path software calls by itself, which must never earn a ban | Your uptime monitor's health checks |

### What a match may contain

| Detector | Fields |
|---|---|
| Falco | the stock rule, container, program, parent program, user, directory, command line, whether there is a terminal |
| CrowdSec | request path or prefix, method, status codes, scenario |
| Wazuh | the parent rule, a log field with an anchored pattern, which attributes changed, the server's role |

A match never contains a network address or a range. See the floors.

## Examples: ours and neighbors

Every `quiet` or `trust` lesson carries at least two real lines in `aegis.tuning_sample`:

- **ours**: a real line of your own work. After the lesson it must be quiet.
- **neighbor**: the attack that looks most like it. After the lesson it must land on exactly the
  rule and level it did before.

This is what makes tuning safe. You cannot quiet your deploy's file wipe and, by accident, quiet
someone at a keyboard wiping a different file, because that neighbor is replayed every time.

When you press **This is normal**, the alert's own raw line becomes the "ours" example, and the
console finds the neighbor: the most recent alert from the same rule that the new match does not
cover. If there is none, it asks you for one.

## The floors

Four checks are code, not settings. No row can turn them off.

1. **Never by address.** A lesson that matches an address or a range is refused. An attacker who
   takes over your build system must not inherit its exemptions. The one exception is a named,
   managed list, such as your uptime monitor's published probe addresses.
2. **Triggers cannot be quieted.** No lesson may quiet, lower or switch off a rule that trips the
   ladder.
3. **Two examples.** A quiet lesson without both an "ours" and a "neighbor" is refused.
4. **Cooldowns.** Every rule that tells a person has a cooldown, so one fault cannot ring a phone
   two hundred times.

## What Apply does

The console writes a row to `aegis.tuning_run` and nothing else. It cannot run a command on any
server. The tuning script on the core host picks the row up and, in order:

1. **Reads** the three tables.
2. **Renders** the detectors' files. The same rows always produce the same bytes.
3. **Checks the floors.**
4. **Proves** the result. Each detector tests the candidate itself, inside its own container, with
   its own tool: Falco validates the rules, CrowdSec tests its configuration, and Wazuh's tester
   replays every example line.
5. **Installs** into the rule volume and signs a list of what it installed. Every other host pulls
   that list, checks the signature and each file's checksum against it, and only then loads the
   rules. A single changed byte is refused whole, and the rules already in place stay.
6. **Records** every check and the outcome in the run row, which is what the console shows you.

If any check fails, **nothing is installed**. The console shows which example failed and how.

**See the exact rule** runs steps 1 to 4 as a preview and shows the generated text, for those who
want to read it.

## The starter set

A new installation is not empty. `db/seed_tuning.sql` carries the lessons learned from running
it in production, each with its measured reason: container pulls, health checks, log rotation,
the operating system's own update jobs, the container runtime's setup process, a deploy rewriting
files with the same content. They are ordinary rows. Read them under **Tuning**; switch off any
that do not apply to you.

## Adding a lesson by hand

**Tuning**, then **Add a lesson by hand**; or add a file to your own folder; or insert a row and its
two examples. Then ask for a run:

```sql
INSERT INTO aegis.tuning_run (asked_by) VALUES ('you@example.com');
```

The same floors and proofs apply. There is no way around them, including the Advanced tables.

## Writing a good lesson

- **Match the program, not the symptom.** Name the program, its parent, and its command line.
- **Narrow first.** A match that covers one command is better than one that covers a directory.
  You can widen it later, and the neighbor will tell you if you went too far.
- **Fix the cause when you can.** If your deploy rewrites every file each time, copying by
  checksum removes the alerts at the source, and a lesson is not needed at all.
- **Write the reason for a stranger.** "Our nightly backup touches this file" will still make
  sense in a year. "False positive" will not.
