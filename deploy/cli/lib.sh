# shellcheck shell=bash
# Shared by the small scripts behind `aegis`.

# planned "what this will do": print one honest line to standard error and exit 3.
# 3 means "not built yet", so a caller can tell it from a failure (1) or a mistake (2).
planned() {
  printf '%s: %s It arrives with the servers; nothing was changed.\n' "${AEGIS_COMMAND:-aegis}" "$1" >&2
  exit 3
}
