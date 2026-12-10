# shellcheck shell=bash
# Shared by every installer. Two halves.
#
# LOCAL half (runs on the operator's machine): aegis_ssh_target, aegis_run_remote, aegis_payload.
# REMOTE half (sent inside the script, runs on the server): everything under "remote library".
#
# THE RULE THAT SHAPES ALL OF IT: an installer must be QUIET. The detectors watch these servers'
# files and sign-ins, so an installer that rewrites an unchanged file, or opens six SSH sessions,
# looks exactly like an attack and can trip the ladder. So:
#   1. ONE SSH session per server. The whole script, and every file it installs, travels on that
#      session's standard input (files ride inside it as one base64 tar stream).
#   2. A file is written only when its content differs. A second run changes nothing.
#   3. /run/aegisforge-deploying is touched before anything changes and cleared at the end, so the
#      drift check does not alarm on changes made on purpose. A run that dies half-way leaves it, on
#      purpose: after an hour the drift it left behind is reported.

# ---------------------------------------------------------------------------------------------
# Local half
# ---------------------------------------------------------------------------------------------

# aegis_ssh_target ROLE: where to reach a server. People reach every server over the administration
# network, where each is named <prefix>-<role>. AEGIS_SSH_<ROLE> overrides the whole target.
aegis_ssh_target() {
  local role=$1 var override
  var="AEGIS_SSH_$(printf '%s' "$role" | tr '[:lower:]' '[:upper:]')"
  override=${!var:-}
  if [ -n "$override" ]; then printf '%s' "$override"; else printf 'root@%s-%s' "${AEGIS_NAME_PREFIX:-aegis}" "$role"; fi
}

# aegis_run_remote ROLE: read a script on standard input and run it on the server in ONE session.
# AEGIS_DRY_RUN=1 prints the script instead, which is how it is reviewed and tested.
aegis_run_remote() {
  local role=$1
  if [ "${AEGIS_DRY_RUN:-0}" = 1 ]; then cat; return; fi
  ssh -o BatchMode=yes -o ConnectTimeout=15 "$(aegis_ssh_target "$role")" bash -s
}

# aegis_payload DIR FILE...: print DIR's files, relative to DIR, as one base64 tar stream. ustar and
# no macOS metadata, because the server's GNU tar warns on the pax headers and AppleDouble files
# that bsdtar adds by default.
aegis_payload() {
  local dir=$1; shift
  (cd "$dir" && COPYFILE_DISABLE=1 tar --format=ustar -cf - "$@") | base64
}

# aegis_quote VALUE: a value quoted for bash, so any character survives the trip inside the script.
aegis_quote() { printf '%q' "$1"; }

# ---------------------------------------------------------------------------------------------
# Remote library: this half is pasted into the script sent to the server.
# ---------------------------------------------------------------------------------------------
aegis_remote_library() {
  cat <<'REMOTE_LIB'
set -euo pipefail
# `put` must run in THIS shell so CHANGED survives it: feed it with `put ... < <(command)`, never
# with a pipe (a pipe would run it in a subshell).

# AEGIS_ROOT lets the test suite run a script against a scratch folder. On a server it is empty.
AEGIS_ROOT=${AEGIS_ROOT:-}
CHANGED=0
MARKER="$AEGIS_ROOT/run/aegisforge-deploying"
STAGE=""

P() { printf '%s%s' "$AEGIS_ROOT" "$1"; }          # a path under the root
say() { printf '%s\n' "$*"; }

begin_deploy() {
  mkdir -p "$(dirname "$MARKER")"
  touch "$MARKER"
  STAGE=$(mktemp -d "${AEGIS_ROOT:-}/run/aegisforge-stage.XXXXXX" 2>/dev/null || mktemp -d)
  trap 'rm -rf "$STAGE"' EXIT
}
end_deploy() { rm -f "$MARKER"; }

# Unpack the payload (a base64 tar stream on standard input) into $STAGE.
unpack_payload() { base64 -d | tar -xf - -C "$STAGE"; }

mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# put DEST MODE OWNER:GROUP < content
# Writes DEST only when its content or mode differs. Sets CHANGED=1 and prints "changed: DEST" if it
# wrote, prints nothing if it did not.
put() {
  local dest tmp mode=$2 owner=${3:-}
  dest=$(P "$1")
  tmp=$(mktemp)
  cat >"$tmp"
  if [ -f "$dest" ] && cmp -s "$tmp" "$dest" && [ "$(mode_of "$dest")" = "${mode#0}" ]; then
    rm -f "$tmp"; return 1
  fi
  mkdir -p "$(dirname "$dest")"
  install -m "$mode" "$tmp" "$dest"
  if [ -n "$owner" ] && [ "$(id -u)" = 0 ]; then chown "$owner" "$dest" || true; fi
  rm -f "$tmp"
  CHANGED=1
  say "changed: $1"
}

# put_from_stage DEST MODE OWNER:GROUP STAGED_RELATIVE_PATH
put_from_stage() { put "$1" "$2" "$3" <"$STAGE/$4"; }

# ensure_dir DIR MODE OWNER:GROUP: create when missing and only then set mode and owner. An existing
# directory is left exactly as it is.
ensure_dir() {
  local dir; dir=$(P "$1")
  [ -d "$dir" ] && return 0
  mkdir -p "$dir"; chmod "$2" "$dir"; CHANGED=1
  if [ -n "${3:-}" ] && [ "$(id -u)" = 0 ]; then chown "$3" "$dir" || true; fi
  say "created: $1"
}

# Real systemd, apt and the like are skipped when AEGIS_TEST is set; the test suite puts stand-ins
# for them on PATH and reads what was called.
restart_if() { # SERVICE FLAG...: restart when any flag is 1
  local svc=$1 flag; shift
  for flag in "$@"; do
    if [ "$flag" = 1 ]; then systemctl restart "$svc"; say "restarted: $svc"; return 0; fi
  done
  return 0
}
enable_now() { systemctl is-enabled --quiet "$1" 2>/dev/null || systemctl enable "$1" >/dev/null 2>&1 || true; }
REMOTE_LIB
}
