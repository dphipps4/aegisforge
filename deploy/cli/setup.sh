#!/usr/bin/env bash
# aegis setup: ask six questions and keep the answers in an encrypted file on THIS machine.
#
#   1. your domain
#   2. the cloud token
#   3. the administration key (the administration network's key)
#   4. the Google sign-in client ids and secrets (Vault, the Wazuh dashboard, the console)
#   5. the Better Stack token   (optional: with none, that channel is off)
#   6. the Slack webhook        (optional: with none, that channel is off)
#
# WHERE THE ANSWERS GO. Only into ~/.config/aegisforge/secrets.enc.yaml, encrypted by sops with an
# age key that stays on this machine (~/.config/sops/age/keys.txt). Never into the repository, never
# onto a server's disk from here, never in a command line or an environment variable, and never
# echoed: secrets are read with echo off and handed to sops on standard input.
#
# Overrides, for tests and unusual layouts:
#   AEGIS_SECRETS_FILE  where the encrypted file goes
#   SOPS_AGE_KEY_FILE   the age key
#   AEGIS_SETUP_YES=1   replace an existing file without asking
set -euo pipefail

secrets_file=${AEGIS_SECRETS_FILE:-$HOME/.config/aegisforge/secrets.enc.yaml}
key_file=${SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/keys.txt}

missing=()
command -v sops >/dev/null 2>&1 || missing+=("sops   (brew install sops, or https://github.com/getsops/sops/releases)")
command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1 || missing+=("age and age-keygen   (brew install age, or https://github.com/FiloSottile/age/releases)")
if [ ${#missing[@]} -gt 0 ]; then
  echo "aegis setup needs these installed first:" >&2
  printf '  %s\n' "${missing[@]}" >&2
  echo "Then run: ./aegis setup   ('./aegis check' lists every tool.)" >&2
  exit 1
fi

if [ -e "$secrets_file" ] && [ "${AEGIS_SETUP_YES:-0}" != 1 ]; then
  printf '%s already exists. Replace it? [y/N] ' "$secrets_file" >&2
  read -r reply
  [ "$reply" = y ] || [ "$reply" = Y ] || { echo "Left it as it was." >&2; exit 0; }
fi

# The age key: made once, kept on this machine, never printed. Back it up somewhere that does not
# depend on these servers: without it the encrypted file cannot be opened.
if [ ! -f "$key_file" ]; then
  mkdir -p "$(dirname "$key_file")"
  (umask 077 && age-keygen -o "$key_file" >/dev/null 2>&1)
  echo "Made an age key at $key_file. Back it up: without it the encrypted file cannot be opened." >&2
fi
recipient=$(age-keygen -y "$key_file")

ask() { # label  -> plain answer on standard output
  local reply; printf '%s' "$1" >&2; read -r reply; printf '%s' "$reply"
}
ask_secret() { # label -> answer with echo off, on standard output
  local reply; printf '%s' "$1" >&2; read -rs reply; printf '\n' >&2; printf '%s' "$reply"
}
yaml_quote() { local q="'"; printf "'%s'" "${1//$q/$q$q}"; }   # single-quoted YAML, so any character survives

echo "Six questions. Secrets are not shown as you type." >&2
domain=$(ask "1. Your domain (for example example.com): ")
cloud_token=$(ask_secret "2. Cloud token (read and write, for Terraform): ")
admin_key=$(ask_secret "3. Administration key (the key that lets servers join the administration network): ")
echo "4. Google sign-in clients, from docs/google-sign-in.md." >&2
google_vault_id=$(ask "   Vault client id: ");        google_vault_secret=$(ask_secret "   Vault client secret: ")
google_wazuh_id=$(ask "   Wazuh dashboard client id: "); google_wazuh_secret=$(ask_secret "   Wazuh dashboard client secret: ")
google_console_id=$(ask "   Console client id: ");     google_console_secret=$(ask_secret "   Console client secret: ")
betterstack=$(ask_secret "5. Better Stack token (blank to leave that channel off): ")
slack=$(ask_secret "6. Slack webhook address (blank to leave that channel off): ")

encrypted=$(mktemp)
trap 'rm -f "$encrypted"' EXIT

mkdir -p "$(dirname "$secrets_file")"
# The plain text goes from this shell straight into sops on a pipe. It is never written to a file,
# so the only copy on disk is the encrypted one.
{
  echo "domain: $(yaml_quote "$domain")"
  echo "cloud_token: $(yaml_quote "$cloud_token")"
  echo "admin_key: $(yaml_quote "$admin_key")"
  echo "google:"
  echo "  vault:   {client_id: $(yaml_quote "$google_vault_id"), client_secret: $(yaml_quote "$google_vault_secret")}"
  echo "  wazuh:   {client_id: $(yaml_quote "$google_wazuh_id"), client_secret: $(yaml_quote "$google_wazuh_secret")}"
  echo "  console: {client_id: $(yaml_quote "$google_console_id"), client_secret: $(yaml_quote "$google_console_secret")}"
  echo "betterstack_token: $(yaml_quote "$betterstack")"
  echo "slack_webhook: $(yaml_quote "$slack")"
} | sops --encrypt --age "$recipient" --input-type yaml --output-type yaml --filename-override secrets.enc.yaml /dev/stdin >"$encrypted"
install -m 600 "$encrypted" "$secrets_file"
echo "Saved, encrypted, to $secrets_file. Nothing was written to the repository." >&2
