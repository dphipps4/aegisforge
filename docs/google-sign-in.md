# Google sign-in

AegisForge has no passwords for people. You prove who you are to Google, and three things accept
that proof: Vault, the Wazuh dashboard, and the console. This is OpenID Connect.

You do this once. It takes about ten minutes, and you need a Google Workspace account, because the
sign-in is limited to people inside your own organization.

## Before you start

You need three addresses. Replace `example.com` with your own domain and `tail1234.ts.net` with your
administration network's name (shown in the Tailscale admin screen under **DNS**).

| For | Address |
|---|---|
| The console | `https://console.example.com` |
| The Wazuh dashboard | `https://security.tail1234.ts.net` |
| The Vault screen | `https://security.tail1234.ts.net:8200` |

Google refuses a redirect to a bare host name or to a numeric address, so each of these must be a
full name. That is why the dashboard and Vault use the administration network's own names.

## Step 1: a project

1. Open [console.cloud.google.com](https://console.cloud.google.com).
2. At the top, press the project menu, then **New project**.
3. Name it `aegisforge`. Choose your organization. Press **Create**.

## Step 2: the consent screen

1. In the menu on the left, open **APIs and services**, then **OAuth consent screen**.
2. Choose **Internal**. This is what limits sign-in to your own organization. Press **Create**.
3. App name: `AegisForge`. Support email: yours. Developer contact: yours. Press **Save and continue**.
4. On the Scopes page add nothing. The three basic ones (`openid`, `email`, `profile`) are always
   allowed. Press **Save and continue**.

## Step 3: three clients

Make three, one for each thing that accepts the sign-in. Separate clients mean one can be replaced
without touching the others.

For each: **APIs and services**, **Credentials**, **Create credentials**, **OAuth client ID**,
application type **Web application**. Leave "Authorized JavaScript origins" empty.

| Name | Authorized redirect URIs (exactly, no trailing slash) |
|---|---|
| `aegisforge-vault` | `http://localhost:8250/oidc/callback` and `https://security.tail1234.ts.net:8200/ui/vault/auth/oidc/oidc/callback` |
| `aegisforge-wazuh` | `https://security.tail1234.ts.net/auth/openid/login` |
| `aegisforge-console` | `https://console.example.com/auth/callback` |

The first Vault address is for signing in from a terminal: the `vault` program opens your browser
and listens on that port for the answer.

When you press **Create**, Google shows a client ID and a client secret. Keep that window open for
the next step.

## Step 4: hand them to AegisForge

    ./aegis setup

Its fourth question asks for each client's ID and secret, one at a time. It never echoes a secret.
The answers are kept in an encrypted file on your own machine.

Once the servers are up, connect the three clients:

    ./aegis setup sign-in

This puts each secret into Vault and never writes one to a file on a server's disk.

Then list who may enter:

    ./aegis operators add you@example.com

`setup sign-in` and `operators add` are planned: today each prints one line saying what it will do
and exits with code 3. Until then, add a row to `aegis.operator` with SQL, as
[`console/README.md`](../console/README.md) describes.

## What is checked at each sign-in

| Where | What must be true |
|---|---|
| Vault | Google says the address is verified, the domain is yours, and the address is on the list for that role |
| Wazuh dashboard | The address is mapped to a role in the dashboard's own role list |
| Console | The address is in the `aegis.operator` table |

Being in your Google organization is not enough for any of them. Each also checks its own list.

## Roles in Vault

| Role | Who it is for | What it can do |
|---|---|---|
| `operator` | Day-to-day | Issue service credentials, read settings. Cannot read stored secrets, cannot unseal or seal. |
| `admin` | Rarely | Change policies and roles. Lasts one hour. |

Sign in from a terminal:

    vault login -method=oidc role=operator

## If it does not work

| You see | Cause |
|---|---|
| `redirect_uri_mismatch` | The address in Google does not match exactly. Check for a trailing slash, `http` against `https`, and the port. |
| `access_denied` with "org_internal" | You signed in with an account outside the organization. |
| The console says you may not enter | Your address is not in the operator list. Run `./aegis operators add`. |
| Vault says "claim hd does not match" | The account's domain is not the one configured. |

## Replacing a client secret

In Google: **Credentials**, open the client, **Add secret**, copy it, then delete the old one.
Then run `./aegis setup sign-in` again for that client. Nobody is signed out.
