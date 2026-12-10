#!/usr/bin/env bash
# aegis check: are the tools installed, and which versions.
#
# terraform and docker create and run the servers, sops and age keep your secrets encrypted on this
# machine, cosign checks the signature on each release, vault is the command-line client for the
# credential store, and ssh reaches the servers. Exits 1 when any is missing.
set -uo pipefail

missing=0
check() { # tool, version command, install hint
  local tool=$1 version=$2 hint=$3 out
  if command -v "$tool" >/dev/null 2>&1; then
    out=$(eval "$version" 2>&1 | head -n 1)
    printf 'ok       %-10s %s\n' "$tool" "$out"
  else
    printf 'MISSING  %-10s install: %s\n' "$tool" "$hint"
    missing=1
  fi
}

check terraform "terraform version"        "brew install terraform   (or https://developer.hashicorp.com/terraform/install)"
check docker    "docker --version"         "https://docs.docker.com/get-docker/"
check sops      "sops --version"           "brew install sops   (or https://github.com/getsops/sops/releases)"
check age       "age --version"            "brew install age   (or https://github.com/FiloSottile/age/releases)"
check cosign    "cosign version 2>&1 | sed -n 's/^GitVersion: *//p'" "brew install cosign   (or https://github.com/sigstore/cosign/releases)"
check vault     "vault version"            "brew install vault   (or https://developer.hashicorp.com/vault/install)"
check ssh       "ssh -V"                   "your system's OpenSSH client"

exit "$missing"
