# AegisForge, for the maintainer: `just` alone lists the recipes. The product itself is the `aegis`
# command and the compose application; nothing here is needed to run it.

set shell := ["bash", "-euo", "pipefail", "-c"]

# List every recipe
[private]
default:
    @just --list --unsorted

# Every Python test and the cleanliness check (about three minutes; needs uv and Docker)
test:
    uv run --with pytest --with-requirements intake/requirements.txt --with-requirements tune/requirements.txt pytest -q
    python3 tools/scrub_check.py

# The console's tests
test-console:
    cd console && npm ci && npm test

# Release: tag the default branch, wait for the workflow, check every package pulls. With no version: the next release candidate
release version="":
    @tools/release.sh {{ version }}

# Check a release again, after making a new package public: just release-check 1.0.0-rc.5
release-check version:
    @tools/release.sh check {{ version }}
