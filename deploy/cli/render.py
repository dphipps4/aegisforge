#!/usr/bin/env python3
"""aegis render: turn the non-secret settings file into the files the servers read.

Reads aegisforge.yaml and writes, to the output folder (default deploy/rendered):

    web.env, data.env, security.env   the compose files' variables (docker compose --env-file)
    ladder.conf                       the ladder's settings for the data server
    wazuh/rolesmapping.json           who may see the Wazuh dashboard after Google sign-in
    puller.conf                       the release puller's settings (owner, name)

NO SECRET IS EVER READ OR WRITTEN HERE. Secrets live only in the encrypted file `aegis setup` makes
and arrive on the servers in memory. The output is the same bytes every time for the same settings
(no dates, no ordering from a dictionary), so a change in it is a change in your settings.

The settings file is read by a small parser for the subset of YAML the example uses (nested
mappings, scalars, lists written as [a, b] or as "- item" lines), so this needs no packages.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

CEILING_MINUTES = 30  # the most a rung may hold by itself: a floor, never a setting


def scalar(text: str):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    if text in ("true", "True"):
        return True
    if text in ("false", "False"):
        return False
    if text in ("", "null", "~"):
        return ""
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def strip_comment(line: str) -> str:
    out, quote = [], ""
    for ch in line:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#":
            break
        out.append(ch)
    return "".join(out).rstrip()


def parse(text: str) -> dict:
    """The YAML subset described in the module docstring."""
    root: dict = {}
    stack = [(-1, root)]
    last_key = None
    for raw in text.splitlines():
        line = strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if body.startswith("- "):
            owner, key = last_key
            if not isinstance(owner.get(key), list):
                owner[key] = []
            owner[key].append(scalar(body[2:]))
            continue
        key, _, value = body.partition(":")
        key, value = key.strip(), value.strip()
        if value == "":
            parent[key] = {}
            stack.append((indent, parent[key]))
            last_key = (parent, key)
        elif value.startswith("[") and value.endswith("]"):
            parent[key] = [scalar(v) for v in value[1:-1].split(",") if v.strip()]
        else:
            parent[key] = scalar(value)
            last_key = (parent, key)
    return root


def get(settings: dict, path: str, default=""):
    node = settings
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return default if node == {} else node


def address(settings: dict, path: str, default: str) -> str:
    value = str(get(settings, path, default))
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        sys.exit(f"aegis render: {path} is '{value}', which is not an IP address")


def env_file(title: str, pairs: list[tuple[str, str]]) -> str:
    head = f"# {title}\n# Rendered by `aegis render` from aegisforge.yaml. Edit that file, not this one.\n# No secret is in here: secrets arrive in memory under /run/aegisforge.\n"
    return head + "".join(f"{key}={value}\n" for key, value in pairs)


def render(settings: dict) -> dict[str, str]:
    web, data, security = (address(settings, f"network.{r}", d) for r, d in (("web", "10.0.1.10"), ("data", "10.0.1.20"), ("security", "10.0.1.30")))
    cidr = str(ipaddress.ip_network(str(get(settings, "network.range", "10.0.0.0/16")), strict=True))
    admin_ip = address(settings, "admin.security_address", "100.64.0.30")
    domain = str(get(settings, "domain", "example.com"))
    demo = str(get(settings, "names.demo", f"demo.{domain}"))
    console = str(get(settings, "names.console", f"console.{domain}"))
    allowed_domain = str(get(settings, "sign_in.allowed_domain", domain))
    db = str(get(settings, "database.name", "app"))
    login = str(get(settings, "database.product_login", "svc_app"))
    for name in (login,):
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", name):
            sys.exit(f"aegis render: database.product_login '{name}' is not a plain role name")
    minutes = get(settings, "ladder.release_minutes", CEILING_MINUTES)
    minutes = minutes if isinstance(minutes, int) and 1 <= minutes <= CEILING_MINUTES else CEILING_MINUTES
    shared = [("WEB_PRIVATE_IP", web), ("DATA_PRIVATE_IP", data), ("SECURITY_PRIVATE_IP", security), ("POSTGRES_DB", db),
              ("INTAKE_PORT", "8480")]
    backups = [("PGBACKREST_REPO1_SFTP_HOST", str(get(settings, "backups.host", "backups.example.com"))),
               ("PGBACKREST_REPO1_SFTP_HOST_USER", str(get(settings, "backups.user", "aegis-backups"))),
               ("PGBACKREST_REPO1_SFTP_HOST_PORT", str(get(settings, "backups.port", 23))),
               ("PGBACKREST_REPO1_SFTP_HOST_FINGERPRINT", str(get(settings, "backups.fingerprint", "0" * 64))),
               ("PGBACKREST_REPO1_PATH", str(get(settings, "backups.path", "/home/aegis-backups")))]
    emails = [str(e) for e in get(settings, "sign_in.allowed_emails", []) or []]
    ladder = [("SERVER", "data"), ("PRIVATE_CIDR", cidr), ("ADMIN_IF", str(get(settings, "admin.interface", "tailscale0"))),
              ("KEEP_OPEN", f"{web}:5432"), ("RELEASE_MINUTES", str(minutes)),
              ("RUNG2_MODE", str(get(settings, "ladder.rung2_mode", "automatic"))), ("PRODUCT_LOGIN", login),
              ("RW_GROUP", "app_rw"), ("RO_GROUP", "app_ro"), ("INTAKE_URL", f"http://{security}:8480"),
              ("INTAKE_TOKEN_FILE", "/run/aegisforge/intake-token"), ("EVIDENCE_REMOTE", str(get(settings, "ladder.evidence_remote", "")))]
    # What the one application reads (deploy/compose/aegisforge.yml), for each server role's wrapper:
    # the address this server publishes on, where the secrets and certificates are, and where the
    # security server's manager, CrowdSec engine, intake, Vault and the database are reached.
    def placed(own: str, admin: str = "127.0.0.1") -> list[tuple[str, str]]:
        return [("AEGIS_BIND", own), ("AEGIS_BIND_ADMIN", admin), ("AEGIS_SECRETS", "/run/aegisforge"),
                ("AEGIS_TLS", "/etc/aegisforge/tls"), ("AEGIS_MANAGER", security),
                ("AEGIS_LAPI_URL", f"http://{security}:8080"), ("AEGIS_RULES_URL", f"http://{security}:8480"),
                ("AEGIS_VAULT_ADDR", f"https://{security}:8200"), ("AEGIS_DB_HOST", data)]
    return {
        "web.env": env_file("Variables for deploy/compose/web.yml", shared + placed(web) + [
            ("AEGIS_AGENT_NAME", "web"), ("AEGIS_CROWDSEC_AGENT_NAME", "web-agent"), ("AEGIS_WEB_LOGS", "/var/log/aegisforge/nginx"),
            ("DEMO_SERVER_NAME", demo), ("CONSOLE_SERVER_NAME", console), ("GOOGLE_ALLOWED_DOMAIN", allowed_domain)]),
        "data.env": env_file("Variables for deploy/compose/data.yml", shared + placed(data) + [("AEGIS_AGENT_NAME", "data")] + backups),
        "security.env": env_file("Variables for deploy/compose/security.yml", shared + placed(security, admin_ip) + [
            ("AEGIS_AGENT_NAME", "security"), ("AEGIS_CROWDSEC_AGENTS", "web-agent"),
            ("SECURITY_ADMIN_IP", admin_ip), ("WAZUH_OIDC_BASE_URL", str(get(settings, "admin.dashboard_url", f"https://security.{domain}"))),
            ("DASHBOARD_CONFIG", "opensearch_dashboards.oidc.yml"), ("NTFY_BASE_URL", str(get(settings, "names.ntfy_url", f"https://ntfy.{domain}"))),
            ("NTFY_UPSTREAM_BASE_URL", str(get(settings, "names.ntfy_upstream", "https://ntfy.sh")))]),
        "ladder.conf": "# The ladder's settings, read as KEY=VALUE lines and never executed. Rendered by `aegis render`.\n"
                       + "".join(f"{k}={v}\n" for k, v in ladder),
        "wazuh/rolesmapping.json": json.dumps([{"op": "add", "path": "/all_access/users", "value": emails}], indent=2) + "\n",
        "puller.conf": "REPO_OWNER=%s\nREPO_NAME=%s\n" % (get(settings, "release.repo_owner", "your-github-account"), get(settings, "release.repo_name", "aegisforge")),
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(prog="aegis render")
    parser.add_argument("--settings", default="aegisforge.yaml", help="the non-secret settings file (default aegisforge.yaml)")
    parser.add_argument("--out", default=str(root / "deploy" / "rendered"), help="where to write (default deploy/rendered)")
    args = parser.parse_args(argv)
    path = Path(args.settings)
    if not path.is_file():
        print(f"aegis render: {path} not found. Copy deploy/aegisforge.example.yaml to {path} and edit it.", file=sys.stderr)
        return 1
    files = render(parse(path.read_text()))
    out = Path(args.out)
    for name, text in files.items():
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.read_text() != text:  # written only when it differs
            target.write_text(text)
            print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
