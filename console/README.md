# The AegisForge console

Seven simple screens on [AdminJS](https://adminjs.co): **Home, Alerts, Tuning, Ladder, Recovery, Channels**, and the "This is normal" dialog that opens from an alert. One decision per screen, plain sentences, big numbers. The stock AdminJS table editors are kept under **Advanced**.

Screenshots of every screen, at 1280 by 800 with demonstration data, are in [`docs/screens`](docs/screens).

## What it can and cannot do

The console **writes rows and nothing else.**

- It can: insert a tuning request (`aegis.tuning_run`, state `asked`, or `preview = true`), insert a ladder request (`aegis.ladder_request`), switch lessons on and off, add lessons and their example lines, change a channel's switch and level, change a rung's automatic or ask-first setting, and write a line to `aegis.change_log` for every one of those, with the signed-in address.
- It cannot: run a command, call another server, render a rule file, read a secret, or change an alert, a drill result or a ladder event. The tuning script and the ladder agent read its rows and do the work; the console then shows the rows they write back (each check's name, result and detail).
- A lesson with `floor = true` cannot be changed, switched off or deleted from any screen, including Advanced. This is enforced on the server (the page also shows a locked switch). A match that holds an IP address or a range is refused in the browser and on the server.
- Channel secrets are never typed here. A channel row names the Vault path where its secret lives.

The database role it uses is `svc_console` from `db/roles.sql`; those grants are the real limit.

## Run it locally (development mode)

You need Node 22 or newer and a Postgres 16 with `db/schema.sql` and `db/roles.sql` loaded.

```sh
# 1. A throwaway Postgres
docker run -d --rm --name aegis-pg -p 127.0.0.1:54329:5432 -e POSTGRES_PASSWORD=throwaway postgres:16-alpine
psql postgres://postgres:throwaway@127.0.0.1:54329/postgres -f ../db/schema.sql -f ../db/roles.sql
psql postgres://postgres:throwaway@127.0.0.1:54329/postgres -c "ALTER ROLE svc_console PASSWORD 'dev'"

# 2. Demonstration data (local viewing only; every row says it is demo data)
psql postgres://postgres:throwaway@127.0.0.1:54329/postgres -f dev/seed_demo.sql
#    optional: an open incident, to see the Ladder in its incident state
psql postgres://postgres:throwaway@127.0.0.1:54329/postgres -f dev/seed_incident.sql

# 3. The console
npm install
cp .env.example .env     # then edit DATABASE_URL to match step 1
set -a; . ./.env; set +a
npm start
```

Open `http://127.0.0.1:3000` and press **Development sign-in**. The first start bundles the page components and takes about half a minute.

`seed_demo.sql` must never be loaded in production. It also adds `dev@example.test` to the operator list.

## Environment variables

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Required. Connection string for the console's login (`svc_console`). |
| `DATABASE_PASSWORD_FILE` | Optional. A file holding the password; read when the console starts. |
| `HOST` | Listen address. Default `127.0.0.1`. The container sets `0.0.0.0`. |
| `PORT` | Default `3000`. |
| `NODE_ENV` | `production` bundles the AdminJS components once at start. Anything else rebuilds them when a file changes. |
| `CONSOLE_URL` | The public address, used for the Google redirect `CONSOLE_URL/auth/callback`. |
| `GOOGLE_CLIENT_ID` | Google OpenID Connect client id. Required unless the development sign-in is on. |
| `GOOGLE_CLIENT_SECRET_FILE` | Path to a file holding the client secret. Never a variable. |
| `ALLOWED_DOMAIN` | Optional. Only addresses at this domain may sign in. |
| `SESSION_SECRET_FILE` | Optional. A file holding the cookie signing secret. Without it a random one is made at start and everyone signs in again after a restart. |
| `WAZUH_DASHBOARD_URL` | Optional. Shown on Home as "Open the Wazuh dashboard". The link is hidden when this is unset. |
| `AEGIS_DEV_LOGIN` | `1` turns on a fixed development sign-in as `dev@example.test`. The console refuses to start with it unless `NODE_ENV` is not `production` and `HOST` is `127.0.0.1`. |

## Sign-in

Google proves the address (authorization code flow with PKCE, using `openid-client`). Entry is allowed only if the lowercase, verified address is in `aegis.operator`. To let someone in, add a row there (Advanced, Operator) or insert it with SQL.

## Tests

```sh
npm test                 # unit tests, no database needed
npm run test:browser     # two browser flows; needs the local Postgres above and `npx playwright install chromium`
npm run screens          # rewrites docs/screens/*.png
```

The browser tests and the screenshot script reset the demo data first, so run them only against a throwaway database. They use `AEGIS_TEST_ADMIN_URL` (a superuser, to load the seed) and `AEGIS_TEST_DATABASE_URL` (the `svc_console` login), defaulting to the Postgres in step 1.

## Container

```sh
docker build -t aegisforge-console .
```

The image runs as the unprivileged `node` user and listens on `0.0.0.0:3000`. Put TLS in front of it.

## How the Advanced menu is built

`@adminjs/sql` reads the `aegis` schema for the lesson, sample, operator, channel, ladder setting, run, request and change log tables. It cannot see the primary key of a table the console may only read (Postgres hides constraints from a role without a write right), so `alert`, `ladder_event` and `drill_result` use a small read-only resource in `src/readonly.js`. The same file nests the form's flattened `match.x` keys again before the adapter writes a jsonb column.
