#!/usr/bin/env bash
# Deterministic nmap stub for BloodScan handoff tests.
#
# Environment:
#   FAKE_NMAP_CAPTURE  Append one JSON array line per invocation with argv.
#   FAKE_NMAP_EXIT     Exit status to return (default 0).
set -u

capture="${FAKE_NMAP_CAPTURE:-}"
if [ -n "$capture" ]; then
  python3 - "$capture" "$@" <<'PY'
import json
import sys

path = sys.argv[1]
argv = sys.argv[2:]
with open(path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(argv) + "\n")
PY
fi

printf 'fake-nmap stdout:'
for arg in "$@"; do
  printf ' %s' "$arg"
done
printf '\n'

printf 'fake-nmap stderr:' >&2
for arg in "$@"; do
  printf ' %s' "$arg" >&2
done
printf '\n' >&2

exit "${FAKE_NMAP_EXIT:-0}"
