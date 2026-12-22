#!/usr/bin/env bash
# A release, start to finish: `just release [VERSION]`. docs/releasing.md says what a release is.
#
#   tools/release.sh [VERSION]      tag the default branch, wait for the release workflow, check it
#   tools/release.sh check VERSION  only the check: can every package be pulled without signing in
#   tools/release.sh next           print the release candidate after the newest tag (tags on
#                                   standard input, one a line, newest first; for the tests)
#
# VERSION is written 1.0.0-rc.5 or v1.0.0-rc.5. With none, it is the release candidate after the
# newest tag. A final version (1.0.0) is never guessed: name it.
#
# WHAT IT REFUSES. It tags the commit GitHub has on the default branch, never a local one, and only
# when that commit's checks are green. It never moves a tag: a version that exists is refused,
# because a version means exact bytes.
#
# WHAT IT CANNOT DO. GitHub makes a new package private and offers no command to change that. The
# check at the end names each package that cannot be pulled and the page where you make it public.
#
# It needs git, gh (signed in), curl and jq. AEGIS_RELEASE_YES=1 skips the one question it asks.
set -euo pipefail

say() { printf '%s\n' "$*"; }
fail() { printf 'release: %s\n' "$*" >&2; exit 1; }

# The release candidate after the newest tag: v1.0.0-rc.4 -> v1.0.0-rc.5.
next_candidate() { # the newest tag
  [[ "$1" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+-rc\.)([0-9]+)$ ]] \
    || fail "the newest tag is '${1:-none}', not a release candidate, so the next version cannot be guessed. Name it: just release 1.0.1-rc.1"
  say "${BASH_REMATCH[1]}$((BASH_REMATCH[2] + 1))"
}

# Can this be pulled by someone who is not signed in? The registry answers 200 only then.
pullable() { # owner/repo/name, tag
  local token
  token=$(curl -fsS "https://ghcr.io/token?scope=repository:$1:pull" 2>/dev/null | jq -r '.token // empty') || return 1
  [ -n "$token" ] || return 1
  [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
        -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' \
        "https://ghcr.io/v2/$1/manifests/$2")" = 200 ]
}

check() { # the version, without its v
  local version=$1 repo owner name private=() missing=() line
  repo=$(gh repo view --json nameWithOwner --jq '.nameWithOwner | ascii_downcase')
  owner=${repo%%/*}
  # The release's own file lists what it built: nothing here is a second list to keep in step.
  local names
  names=$(gh release download "v$version" --pattern aegisforge-release.json --output - | jq -r '.images | keys[]') \
    || fail "the release v$version has no aegisforge-release.json; did its workflow finish?"
  for name in $names compose; do
    if pullable "$repo/$name" "$version"; then line="ok       "; else line="NOT PUBLIC"; private+=("$name"); fi
    say "  $line $name:$version"
  done
  # "edge" is the newest release's images under a second name; the compose application has none.
  for name in $names; do
    pullable "$repo/$name" edge || missing+=("$name")
  done
  if [ ${#missing[@]} -eq 0 ]; then say "  ok        every image also answers to the tag edge"
  else say "  NO TAG edge on: ${missing[*]}"; fi
  if [ ${#private[@]} -gt 0 ]; then
    say
    say "GitHub makes a new package private. Make each of these public, once, on its settings page"
    say "(Danger Zone, Change visibility, Public), then run: just release-check $version"
    for name in "${private[@]}"; do
      say "  https://github.com/users/$owner/packages/container/${repo#*/}%2F$name/settings"
    done
    return 1
  fi
  [ ${#missing[@]} -eq 0 ] || return 1
  say "v$version can be pulled by anyone, and edge names it."
}

case "${1:-}" in
  next)  read -r newest || true; next_candidate "${newest:-}"; exit 0 ;;
  check) [ $# -eq 2 ] || fail "usage: tools/release.sh check VERSION"; v=${2#v}; check "$v"; exit $? ;;
  -h|--help|help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
esac
[ $# -le 1 ] || fail "usage: tools/release.sh [VERSION]"

for tool in git gh curl jq; do command -v "$tool" >/dev/null || fail "$tool is not installed"; done
cd "$(git rev-parse --show-toplevel)"
branch=$(gh repo view --json defaultBranchRef --jq .defaultBranchRef.name)
git fetch --quiet --tags origin "$branch"
commit=$(git rev-parse "origin/$branch")

if [ -n "${1:-}" ]; then
  tag="v${1#v}"
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "'$1' is not a version: write 1.2.3 or 1.2.3-rc.1"
else
  tag=$(next_candidate "$(git tag --list 'v[0-9]*' --sort=-creatordate | head -n 1)")
fi
version=${tag#v}
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  fail "$tag exists. A version means exact bytes and is never moved: choose the next one."
fi

# Only a commit whose checks are green is released.
checks=$(gh run list --workflow checks --commit "$commit" --json status,conclusion --jq '[.[] | select(.status == "completed")][0].conclusion // "none"')
[ "$checks" = success ] || fail "the checks on origin/$branch ($(git rev-parse --short "$commit")) are '$checks', not green. Nothing was tagged."

say "Release $tag from origin/$branch:"
say "  $(git log -1 --format='%h %s' "$commit")"
if [ "${AEGIS_RELEASE_YES:-}" != 1 ]; then
  read -r -p "Tag it and start the release workflow? [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || fail "nothing was tagged."
fi
git tag "$tag" "$commit"
git push --quiet origin "$tag"
say "pushed $tag; waiting for the release workflow to start"

run=""
for _ in $(seq 1 30); do
  run=$(gh run list --workflow release.yml --branch "$tag" --limit 1 --json databaseId --jq '.[0].databaseId // empty')
  [ -n "$run" ] && break
  sleep 4
done
[ -n "$run" ] || fail "the release workflow did not start for $tag. Look at the Actions page."
gh run watch "$run" --exit-status --interval 20 >/dev/null \
  || fail "the release workflow failed: gh run view $run --log-failed. The tag $tag stays; fix and release the next version."
say "the release workflow is green"
say
check "$version"
