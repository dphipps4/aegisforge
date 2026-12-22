# Behavior

What AegisForge does in each situation, stated plainly, so nothing it does is a surprise.

## Ordinary days

| Situation | What it does |
|---|---|
| A scanner probes your site | CrowdSec bans the address at the firewall for 4 hours. A second offense in a week earns 24 hours, a third a week. Recorded as blocked. Nobody is told. |
| Thirty or more bans in ten minutes | You are told once, then not again for 30 minutes |
| Someone attacks SSH | Banned, and you are told every time |
| A program starts in a container that the starter set knows | Nothing |
| A program starts that it does not know | Recorded. Told if the stock rule's level reaches 10. |
| A shell is opened in a container from a keyboard | You are told at once, at the highest Falco priority |
| A system file changes during a release | Nothing: the release marked itself in progress and copies by checksum |
| A system file changes with no release to explain it | You are told, at most once an hour for the same file |
| A scheduled job fails or does not run | Its heartbeat is missed and Better Stack opens an incident |

## Changing settings

| Situation | What it does |
|---|---|
| You press This is normal and Apply | A request row is written. The tuning script renders, checks the floors, proves both examples, installs, and reports each check. |
| A lesson would quiet its own neighbor | Nothing is installed. The console names the example that failed. |
| A lesson matches a network address | Refused in the page and again on the server |
| You try to switch off a floor | Refused everywhere, including the Advanced tables |
| A host pulls rules whose signature or checksum is wrong | It refuses them whole and keeps the rules it has, and you are told: half-applied tuning is itself a finding |
| The database is read-only or down | Lessons cannot be changed until it is back. Every detector keeps running on its last files. Detection never waits for the database. |

## An incident

| Situation | What it does |
|---|---|
| A file changes in the keys or secrets folder on the data server | Evidence is saved and copied offsite. Block and Read-only go on. Every channel is told and Better Stack phones. A release timer is armed. |
| A burst of failed SSH to the data server from inside the private network | The same |
| Thirty minutes pass and nobody acted | Both rungs are released, and the message says this is not an all-clear |
| You press Hold | The timer is cancelled. It stays contained until you release it. |
| The timer fires while a hold is in effect | Nothing changes, and you are told that it was refused |
| A trigger fires inside a maintenance window | You are told. The ladder does not trip. |
| A maintenance window's timer fails | The window still ends on time, because its end is read from a file at each trigger |
| You press Rotate | Every database password and service credential is replaced and each service restarts onto the new one |
| You press Fail over | The data server is rebuilt in the second location, restored, given fresh credentials, and the product is pointed at it |
| The data server restarts while contained | It comes back released. The firewall chain and the marker live in memory, on purpose. |

## What it never does

- It never deletes anything.
- It never writes to, moves or removes a backup.
- It never holds a rung for more than 30 minutes without a person.
- It never trusts a network address to quiet an alarm.
- It never puts a secret in a file on a server's disk, a process argument, a database row or a message.
- It never lets the console run a command.
- It never installs a release that is not signed by this repository's release workflow.

## When part of AegisForge is down

| Down | Effect | Still works |
|---|---|---|
| The console | You cannot change settings from the browser | Detection, alerts, the ladder, the commands |
| The tuning script | Requests wait in the table | Everything else, on the last installed rules |
| Intake | Alerts are not recorded or sent by the detectors' path | The ladder still acts; it does not need intake to contain. Heartbeats and outside checks still raise alarms. |
| Vault | Services cannot fetch new credentials; a restarted service cannot start | Services already running keep running |
| The security server | Detection is not judged and nothing inside reports | Your product, the ladder's local script on the data server, and Better Stack's outside view |
| The administration path | You cannot sign in to servers | Everything automatic, including the release timer |
