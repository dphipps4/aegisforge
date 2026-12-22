#!/usr/bin/env bash
# aegis-puller: the release puller. It runs on EVERY server, once a minute, from a systemd timer
# (aegisforge-puller.timer). Installed as /usr/local/sbin/aegis-puller by install_puller.sh.
#
# WHAT IT DOES. It reads the wanted image digests from a release file in this repository's GitHub
# releases, checks that each wanted image is SIGNED BY THIS REPOSITORY'S RELEASE WORKFLOW, and only
# then runs `docker compose up -d` for the services whose digest changed. An unsigned image, or one
# signed by anything else, is refused and logged, and the old one keeps running.
#
# WHY PULL, NOT PUSH. The build never connects to a server, so there is no deploy key and no stored
# network secret to steal, and no inbound SSH to mistake for an attack. A release arrives as one local
# process on each server doing a known set of things. The cost: a release lands within a minute, not
# at the instant the build ends.
#
# THE TRUST ANCHOR is the signature, not the release file. Each image is signed by GitHub Actions with
# its OpenID Connect identity (keyless signing), and `cosign verify` is bound to the certificate
# identity of THIS repository's release workflow and to GitHub's token issuer. The release file is
# also signed (a sigstore bundle beside it) and checked the same way, so it cannot be swapped for an
# older one that names images nobody meant to run. An image is only ever named by digest (@sha256:),
# never by tag, so what was verified is exactly what is started.
#
# Configuration, /etc/aegisforge/puller.conf (KEY=VALUE lines, read and never executed):
#   REPO_OWNER   the GitHub account or organization that owns the repository
#   REPO_NAME    the repository
#   ROLE         web, data or security
#   TOKEN_FILE   optional: a read-only token for a PRIVATE repository, in memory (/run/aegisforge)
# The files it reads and writes:
#   /etc/aegisforge/images.env   AEGIS_IMAGE_<SERVICE>=<ref>@sha256:<digest>, one per service
#   /var/lib/aegisforge/puller/  the last release seen and the refusals already reported
#
# Quiet: with nothing new it touches nothing and prints nothing. When it does start a service it
# marks /run/aegisforge-deploying first and clears it after, so the drift check does not alarm.
set -uo pipefail

AEGIS_ROOT=${AEGIS_ROOT:-}
CONF=${AEGIS_PULLER_CONF:-$AEGIS_ROOT/etc/aegisforge/puller.conf}
IMAGES_ENV=${AEGIS_IMAGES_ENV:-$AEGIS_ROOT/etc/aegisforge/images.env}
STATE=${AEGIS_PULLER_STATE:-$AEGIS_ROOT/var/lib/aegisforge/puller}
COMPOSE_DIR=${AEGIS_COMPOSE_DIR:-$AEGIS_ROOT/opt/aegisforge/deploy/compose}
MARKER=$AEGIS_ROOT/run/aegisforge-deploying
ISSUER="https://token.actions.githubusercontent.com"
RELEASE_WORKFLOW=".github/workflows/release.yml"
RELEASE_ASSET="aegisforge-release.json"
RELEASE_BUNDLE="aegisforge-release.json.sigstore.json"

log() { logger -t aegis-puller "$*" 2>/dev/null || true; echo "aegis-puller: $*" >&2; }
refuse() { logger -t aegis-puller -p auth.err "REFUSED: $*" 2>/dev/null || true; echo "aegis-puller: REFUSED: $*" >&2; }

setting() { # key, default
  local value=""
  [[ -r "$CONF" ]] && value=$(grep -E "^$1=" "$CONF" 2>/dev/null | tail -n 1 | cut -d= -f2-)
  printf '%s' "${value:-$2}"
}

REPO_OWNER=$(setting REPO_OWNER "")
REPO_NAME=$(setting REPO_NAME "")
ROLE=$(setting ROLE "")
TOKEN_FILE=$(setting TOKEN_FILE "")

[[ "$REPO_OWNER" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]] || { log "REPO_OWNER is not set to a plain account name in $CONF"; exit 0; }
[[ "$REPO_NAME" =~ ^[A-Za-z0-9._-]+$ ]] || { log "REPO_NAME is not set to a plain repository name in $CONF"; exit 0; }
case "$ROLE" in
  web)      SERVICES="demo console" ;;
  data)     SERVICES="postgres" ;;
  security) SERVICES="intake tune" ;;
  *) log "ROLE must be web, data or security in $CONF"; exit 0 ;;
esac

# The identity a good signature must carry: this repository's release workflow, on its default
# branch or a version tag. Dots in the names are escaped, because this is a regular expression.
escape() { printf '%s' "$1" | sed 's/[.]/\\./g'; }
IDENTITY_REGEXP="^https://github\\.com/$(escape "$REPO_OWNER")/$(escape "$REPO_NAME")/$(escape "$RELEASE_WORKFLOW")@refs/(heads/master|tags/v[0-9].*)\$"

mkdir -p "$STATE"
exec 9>"$STATE/lock"
flock -n 9 || exit 0   # a previous run is still going

# fetch NAME DEST: one release asset. A public repository is a plain download; a private one needs
# the token, passed to curl on standard input so it never appears in a process list.
fetch() {
  local name=$1 dest=$2 base="https://github.com/$REPO_OWNER/$REPO_NAME/releases/latest/download"
  if [[ -n "$TOKEN_FILE" && -r "$TOKEN_FILE" ]]; then
    local api="https://api.github.com/repos/$REPO_OWNER/$REPO_NAME/releases/latest" id
    id=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat "$TOKEN_FILE")" \
         | curl -fsSL --proto '=https' --tlsv1.2 -m 20 -K - "$api" 2>/dev/null \
         | jq -r --arg n "$name" '.assets[] | select(.name == $n) | .id' 2>/dev/null)
    [[ -n "$id" ]] || return 1
    printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/octet-stream"\n' "$(cat "$TOKEN_FILE")" \
      | curl -fsSL --proto '=https' --tlsv1.2 -m 60 -K - -o "$dest" "https://api.github.com/repos/$REPO_OWNER/$REPO_NAME/releases/assets/$id" 2>/dev/null
  else
    curl -fsSL --proto '=https' --tlsv1.2 -m 20 -o "$dest" "$base/$name" 2>/dev/null
  fi
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch "$RELEASE_ASSET" "$work/release.json" || exit 0          # no release yet, or GitHub is down: do nothing
# Nothing to do at all when the file is the one already handled.
new_sum=$( (sha256sum "$work/release.json" 2>/dev/null || shasum -a 256 "$work/release.json") | cut -d' ' -f1)
[[ -f "$STATE/last-release" && "$(cat "$STATE/last-release")" == "$new_sum" && ! -f "$STATE/retry" ]] && exit 0

if ! fetch "$RELEASE_BUNDLE" "$work/release.json.sigstore.json"; then
  refuse "the release has no signature bundle ($RELEASE_BUNDLE); nothing was changed"
  exit 0
fi
if ! cosign verify-blob --bundle "$work/release.json.sigstore.json" \
       --certificate-identity-regexp "$IDENTITY_REGEXP" --certificate-oidc-issuer "$ISSUER" \
       "$work/release.json" >/dev/null 2>"$work/verify-blob.err"; then
  refuse "the release file's signature is not from $REPO_OWNER/$REPO_NAME's release workflow; nothing was changed ($(head -c 200 "$work/verify-blob.err" | tr '\n' ' '))"
  echo "$new_sum" >"$STATE/last-release"; rm -f "$STATE/retry"
  exit 0
fi

touch "$IMAGES_ENV" 2>/dev/null || true
retry=0
to_start=()
to_ref=()
for svc in $SERVICES; do
  ref=$(jq -r --arg s "$svc" '.images[$s] // empty' "$work/release.json" 2>/dev/null)
  [[ -n "$ref" ]] || continue
  var="AEGIS_IMAGE_$(printf '%s' "$svc" | tr '[:lower:]' '[:upper:]')"
  current=$(grep -E "^$var=" "$IMAGES_ENV" 2>/dev/null | tail -n 1 | cut -d= -f2-)
  [[ "$current" == "$ref" ]] && continue

  # Only an image named by digest can be verified as what will run.
  if [[ ! "$ref" =~ ^[a-z0-9./_-]+@sha256:[0-9a-f]{64}$ ]]; then
    refuse "$svc: '$ref' is not an image named by digest; the old image keeps running"
    continue
  fi
  # A refusal already reported for this exact digest is not reported again every minute.
  if [[ -f "$STATE/refused" ]] && grep -qxF "$ref" "$STATE/refused"; then continue; fi

  if cosign verify --certificate-identity-regexp "$IDENTITY_REGEXP" --certificate-oidc-issuer "$ISSUER" \
       "$ref" >/dev/null 2>"$work/verify-$svc.err"; then
    to_start+=("$svc")
    to_ref+=("$ref")
  else
    refuse "$svc: $ref is not signed by $REPO_OWNER/$REPO_NAME's release workflow; the old image keeps running ($(head -c 200 "$work/verify-$svc.err" | tr '\n' ' '))"
    echo "$ref" >>"$STATE/refused"
  fi
done

if (( ${#to_start[@]} > 0 )); then
  mkdir -p "$(dirname "$MARKER")"; touch "$MARKER"
  # Write the images file only with the verified references, and only when it differs.
  new_env=$(cat "$IMAGES_ENV" 2>/dev/null || true)
  i=0
  for svc in "${to_start[@]}"; do
    var="AEGIS_IMAGE_$(printf '%s' "$svc" | tr '[:lower:]' '[:upper:]')"
    new_env=$(printf '%s\n' "$new_env" | grep -v "^$var=" || true)
    new_env=$(printf '%s\n%s=%s' "$new_env" "$var" "${to_ref[$i]}")
    i=$((i + 1))
  done
  new_env=$(printf '%s\n' "$new_env" | sed '/^$/d')
  printf '%s\n' "$new_env" >"$work/images.env"
  cmp -s "$work/images.env" "$IMAGES_ENV" || install -m 0644 "$work/images.env" "$IMAGES_ENV"

  env_args=(--env-file "$AEGIS_ROOT/etc/aegisforge/$ROLE.env")
  [[ -f "$AEGIS_ROOT/etc/aegisforge/$ROLE.env" ]] || env_args=()
  if docker compose -f "$COMPOSE_DIR/$ROLE.yml" ${env_args[@]+"${env_args[@]}"} --env-file "$IMAGES_ENV" up -d --no-build "${to_start[@]}"; then
    log "started ${to_start[*]} from release $(jq -r '.version // "unknown"' "$work/release.json")"
  else
    log "docker compose failed for ${to_start[*]}; will retry"
    retry=1
  fi
  rm -f "$MARKER"
fi

echo "$new_sum" >"$STATE/last-release"
if (( retry )); then touch "$STATE/retry"; else rm -f "$STATE/retry"; fi
exit 0
