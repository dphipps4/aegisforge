#!/usr/bin/env bash
# install_puller.sh ROLE: install the release puller (puller.sh) and its timer on one server.
#
#   AEGIS_REPO_OWNER   the GitHub account or organization that owns this repository (required)
#   AEGIS_REPO_NAME    the repository's name (required)
#   AEGIS_DRY_RUN=1    print the script instead of running it
#
# The repository's owner and name are VARIABLES, not constants: they are the release workflow
# identity every image signature is checked against (puller.sh). A fork sets its own, and then trusts
# only its own releases.
#
# It also installs cosign, the signature checker, at a pinned version. The binary is checked against
# a SHA-256 written here, so a tampered download is not installed. Idempotent and quiet: one SSH
# session, a file written only when its content differs, the marker around any change.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
source "$here/lib.sh"

ROLE=${1:-}
case "$ROLE" in
  web|data|security) ;;
  *) echo "usage: install_puller.sh web|data|security" >&2; exit 2 ;;
esac
OWNER=${AEGIS_REPO_OWNER:-}
NAME=${AEGIS_REPO_NAME:-}
[[ "$OWNER" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]] || { echo "install_puller.sh: set AEGIS_REPO_OWNER to the GitHub account that owns the repository" >&2; exit 2; }
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "install_puller.sh: set AEGIS_REPO_NAME to the repository's name" >&2; exit 2; }

# cosign, pinned. These are the release's own published checksums (cosign_checksums.txt, v2.5.3).
COSIGN_VERSION=${AEGIS_COSIGN_VERSION:-v2.5.3}
COSIGN_SHA256_AMD64=783b5d6c74105401c63946c68d9b2a4e1aab3c8abce043e06b8510b02b623ec9
COSIGN_SHA256_ARM64=bffabe4cf183122b7de3111257a863c99e7dc6cf1093bfd7bf961de1795589b8

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/systemd"
cp "$here/puller.sh" "$stage/puller.sh"
cp "$here/systemd/aegisforge-puller.service" "$here/systemd/aegisforge-puller.timer" "$stage/systemd/"

{
  aegis_remote_library
  printf 'ROLE=%s\n' "$(aegis_quote "$ROLE")"
  printf 'OWNER=%s\nNAME=%s\n' "$(aegis_quote "$OWNER")" "$(aegis_quote "$NAME")"
  printf 'COSIGN_VERSION=%s\nCOSIGN_SHA256_AMD64=%s\nCOSIGN_SHA256_ARM64=%s\n' "$COSIGN_VERSION" "$COSIGN_SHA256_AMD64" "$COSIGN_SHA256_ARM64"
  echo 'begin_deploy'
  echo "unpack_payload <<'AEGIS_PAYLOAD'"
  aegis_payload "$stage" puller.sh systemd/aegisforge-puller.service systemd/aegisforge-puller.timer
  echo 'AEGIS_PAYLOAD'
  cat <<'BODY'
UNITS_CHANGED=0
ensure_dir /etc/aegisforge 0750 root:root
ensure_dir /var/lib/aegisforge/puller 0750 root:root

# cosign, only when it is missing or a different version.
have=$(cosign version 2>/dev/null | sed -n 's/^GitVersion: *//p' | head -n 1 || true)
if [ "$have" != "$COSIGN_VERSION" ]; then
  case "$(uname -m)" in
    x86_64)  arch=amd64; want=$COSIGN_SHA256_AMD64 ;;
    aarch64) arch=arm64; want=$COSIGN_SHA256_ARM64 ;;
    *) say "cosign: no pinned checksum for $(uname -m); install it by hand"; arch="" ;;
  esac
  if [ -n "$arch" ]; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$STAGE/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$arch"
    got=$(sha256sum "$STAGE/cosign" | cut -d' ' -f1)
    if [ "$got" = "$want" ]; then
      put /usr/local/bin/cosign 0755 root:root <"$STAGE/cosign" || true
    else
      say "cosign: the download's checksum does not match the pinned one; NOT installed"
    fi
  fi
fi

# The puller's settings. The owner and name are the identity every signature is checked against.
put /etc/aegisforge/puller.conf 0644 root:root < <(printf 'REPO_OWNER=%s\nREPO_NAME=%s\nROLE=%s\n' "$OWNER" "$NAME" "$ROLE") || true
put_from_stage /usr/local/sbin/aegis-puller 0755 root:root puller.sh || true
if put_from_stage /etc/systemd/system/aegisforge-puller.service 0644 root:root systemd/aegisforge-puller.service; then UNITS_CHANGED=1; fi
if put_from_stage /etc/systemd/system/aegisforge-puller.timer 0644 root:root systemd/aegisforge-puller.timer; then UNITS_CHANGED=1; fi
if [ "$UNITS_CHANGED" = 1 ]; then systemctl daemon-reload; fi
enable_now aegisforge-puller.timer
systemctl is-active --quiet aegisforge-puller.timer || systemctl start aegisforge-puller.timer

end_deploy
if [ "$CHANGED" = 0 ]; then say "unchanged: the puller on the $ROLE server is already installed"; fi
BODY
} | aegis_run_remote "$ROLE"
