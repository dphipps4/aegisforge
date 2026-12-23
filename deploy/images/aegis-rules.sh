#!/bin/sh
# aegis-rules DETECTOR JOB [JOB...]          DETECTOR is falco, wazuh or crowdsec
#
# Runs inside a detector's own container, beside the running detector, and does up to two jobs
# for ever:
#
#   prove   The tuning script writes a CANDIDATE set of rules to $rules/candidate/<id>/ and, last
#           of all, a file named READY there. This answers each candidate with the detector's own
#           tester and writes the answer to $verdicts/<id>/:
#             <detector>.out    what the tester printed
#             <detector>.rc     its exit status
#             <detector>.done   written last: the answer is whole
#           Nothing live is touched. The tuning script installs a candidate only when every
#           detector it asked has said yes, so a candidate one detector refuses is loaded by none.
#
#   load    Puts the LIVE rules ($rules/<detector>/) where this detector reads them, and tells it
#           to read them again, each time they change. Falco needs no such job: it watches its
#           folder by itself.
#
#   place   Alone, and then it exits: puts the live rules in place without telling the detector.
#           Used once at start, before the detector runs.
#
# Why here and not in the tuning script: the tester has to be the detector's own program at the
# detector's own version, and the tuning script's container has neither the programs nor the
# Docker socket to start them.
set -u

detector="${1:?usage: aegis-rules falco|wazuh|crowdsec prove|load|place ...}"
shift
jobs=" $* "
rules="${AEGIS_RULES_DIR:-/rules}"
verdicts="${AEGIS_VERDICTS_DIR:-/verdicts}"
interval="${AEGIS_RULES_INTERVAL:-3}"
wazuh="${AEGIS_WAZUH_DIR:-/var/ossec}"
crowdsec="${AEGIS_CROWDSEC_DIR:-/etc/crowdsec}"
scratch="${AEGIS_RULES_SCRATCH:-/tmp/aegis-candidate}"

say() { echo "aegis-rules ($detector): $*" >&2; }

# ---- the testers: each takes a candidate folder and prints what its detector says --------------
test_falco() {
  # The stock rules first, then every file of the candidate in name order, as the running Falco
  # loads them: ours (which add exceptions to rules the stock file defines), then the consumer's own.
  set -- "$1" -V "${AEGIS_FALCO_STOCK:-/etc/falco/falco_rules.yaml}"
  for f in "$1"/falco/*.yaml; do
    [ -e "$f" ] && set -- "$@" -V "$f"
  done
  shift
  falco "$@"
}

test_wazuh() {
  # A copy of the manager's settings that reads the candidate's rules in place of the live ones.
  # The tester loads the whole rule set from it and replays the sample lines; the running manager
  # and its live rules are not touched.
  cd "$wazuh" || return 125
  c=etc/aegis-candidate
  mkdir -p "$c/rules" && cp "$1/wazuh/local_rules.xml" "$c/rules/local_rules.xml" || return 125
  sed "s#<rule_dir>etc/rules</rule_dir>#<rule_dir>$c/rules</rule_dir>#" etc/ossec.conf > "$c/ossec.conf"
  if ! grep -q "<rule_dir>$c/rules</rule_dir>" "$c/ossec.conf"; then
    echo "CRITICAL: aegis: ossec.conf has no <rule_dir>etc/rules</rule_dir> line, so the candidate rules cannot be tested"
    return 1
  fi
  chown -R root:wazuh "$c" 2>/dev/null
  chmod 750 "$c" "$c/rules" && chmod 640 "$c/ossec.conf" "$c/rules/local_rules.xml"
  samples="$1/wazuh/samples.txt"
  [ -f "$samples" ] || samples=/dev/null
  # The same lines the tuning script has always read: one block per sample, and any refusal.
  bin/wazuh-logtest-legacy -c "$c/ossec.conf" -v < "$samples" 2>&1 \
    | grep -E '^\*\*Phase 1|Rule id:|Level:|CRITICAL|ERROR.*(rules|xml)'
  return 0
}

test_crowdsec() {
  # A copy of the whole settings folder with the candidate's parsers and scenarios in it, and
  # CrowdSec's own "test the configuration and exit". Its own database is left alone.
  rm -rf "$scratch"
  mkdir -p "$scratch" && cp -a "$crowdsec/." "$scratch/" || return 125
  place_crowdsec "$1/crowdsec" "$scratch"
  # The test leaves CrowdSec's central service out (the online_client block). As shipped, "test the
  # configuration" signs in there, so a refusal or an outage of an outside service failed every
  # candidate and no lesson could be installed (measured 2026-12-20: it answered 403 for an hour).
  sed -e "s#$crowdsec/#$scratch/#g" -e "s#db_path: .*#db_path: $scratch/test.db#" \
      -e '/online_client:/,/credentials_path:/d' "$crowdsec/config.yaml" > "$scratch/config.yaml"
  crowdsec -t -c "$scratch/config.yaml" > "$scratch/out.txt" 2>&1
  rc=$?
  grep -E 'level=fatal' "$scratch/out.txt" || tail -n 3 "$scratch/out.txt"
  rm -rf "$scratch"
  return "$rc"
}

# ---- placing ------------------------------------------------------------------------------------
place_crowdsec() {     # $1 = a rendered crowdsec folder, $2 = a CrowdSec settings folder
  # Ours are the files named aegis-*. Any of ours that is no longer rendered goes. Beside the parsers
  # and scenarios, a product's own acquisition files (which logs to read) and its own notifiers.
  for part in parsers/s02-enrich scenarios acquis.d notifications; do
    mkdir -p "$2/$part"
    for old in "$2/$part"/aegis-*.yaml; do
      [ -e "$old" ] && rm -f "$old"
    done
    for new in "$1/$part"/aegis-*.yaml; do
      [ -e "$new" ] && cp "$new" "$2/$part/"
    done
  done
  # The remediation profiles: the product's own when its folder holds one, and otherwise ours, which
  # the compose file places beside it (aegis-default-profiles.yaml). An agent has neither and keeps
  # what its image came with: only the engine decides.
  for from in "$1/aegis-consumer-profiles.yaml" "$2/aegis-default-profiles.yaml"; do
    [ -s "$from" ] || continue
    if [ "$(sha256sum < "$from")" != "$(cat "$2/profiles.yaml" 2>/dev/null | sha256sum)" ]; then
      cp "$from" "$2/profiles.yaml.aegis" && mv "$2/profiles.yaml.aegis" "$2/profiles.yaml"
    fi
    break
  done
  return 0
}

place_wazuh() {        # returns 0 when the live rules changed what the manager has
  src="$rules/wazuh/local_rules.xml"
  dst="$wazuh/etc/rules/local_rules.xml"
  [ -f "$src" ] || return 1
  # By checksum: the manager's image has no cmp.
  [ "$(sha256sum < "$src")" = "$(sha256sum < "$dst" 2>/dev/null)" ] && return 1
  cp "$src" "$dst.aegis" || return 1
  chown wazuh:wazuh "$dst.aegis" 2>/dev/null
  chmod 660 "$dst.aegis"
  mv "$dst.aegis" "$dst"
}

sum_of() {             # one checksum over our rendered CrowdSec files
  ( cd "$rules/crowdsec" 2>/dev/null && find parsers scenarios acquis.d notifications aegis-consumer-profiles.yaml -type f -name 'aegis-*.yaml' 2>/dev/null | sort | xargs cat 2>/dev/null ) | sha256sum | cut -d' ' -f1
}

# ---- the two jobs -------------------------------------------------------------------------------
prove_all() {
  for ready in "$rules"/candidate/*/READY; do
    [ -e "$ready" ] || continue
    dir="${ready%/READY}"
    id="${dir##*/}"
    out="$verdicts/$id"
    [ -e "$out/$detector.done" ] && continue
    mkdir -p "$out"
    "test_$detector" "$dir" > "$out/$detector.out.part" 2>&1
    rc=$?
    echo "$rc" > "$out/$detector.rc"
    mv "$out/$detector.out.part" "$out/$detector.out"
    : > "$out/$detector.done"
    say "candidate $id: exit $rc"
  done
  # An answer whose candidate is gone is of no use to anyone.
  for old in "$verdicts"/*; do
    [ -d "$old" ] && [ ! -d "$rules/candidate/${old##*/}" ] && rm -rf "$old"
  done
  return 0
}

loaded=""
load_once() {
  case "$detector" in
    wazuh)
      # Not before the manager's daemons are up: its own start is still copying its settings.
      [ -n "$(ls "$wazuh"/var/run/wazuh-analysisd-*.pid 2>/dev/null)" ] || return 0
      if place_wazuh; then
        say "the rules changed; restarting the manager's daemons to read them"
        "$wazuh/bin/wazuh-control" restart > /dev/null 2>&1 || say "the restart failed"
      fi
      ;;
    crowdsec)
      now="$(sum_of)"
      [ "$now" = "$loaded" ] && return 0
      place_crowdsec "$rules/crowdsec" "$crowdsec"
      loaded="$now"
      say "the rules changed; telling CrowdSec to read them"
      pid="$(pidof crowdsec 2>/dev/null | cut -d' ' -f1)"
      [ -n "$pid" ] && kill -HUP "$pid" || say "CrowdSec is not running yet; it reads them when it starts"
      ;;
  esac
  return 0
}

case "$jobs" in
  " place ")
    case "$detector" in
      wazuh) place_wazuh; exit 0 ;;
      crowdsec) place_crowdsec "$rules/crowdsec" "$crowdsec"; exit 0 ;;
      *) exit 0 ;;
    esac
    ;;
esac

# What is in place at start is what the detector starts with: only a later change is a reload.
[ "$detector" = crowdsec ] && loaded="$(sum_of)"

while :; do
  case "$jobs" in *" prove "*) prove_all ;; esac
  case "$jobs" in *" load "*) load_once ;; esac
  [ -n "${AEGIS_RULES_ONCE:-}" ] && exit 0
  sleep "$interval"
done
