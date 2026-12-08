#!/usr/bin/env bash
# Bench boltcutter binaries on loopback origins, interleaved: bench/run.sh target/release/boltcutter [other ...]
# The first binary is the baseline. ROUNDS and RUNS set the rounds and the runs per round (2 and 5).
# bench/run.sh --e2e UNSHACKLE_CHECKOUT BINARY [OLD_BINARY OLD_CHECKOUT] times the same origins through unshackle:
# Python against the binaries, in interleaved rounds. It needs uv and a synced environment in the first checkout.
# Loopback numbers measure CPU and the cost per request, not a CDN.
set -euo pipefail
usage="usage: bench/run.sh BINARY [BINARY ...] | bench/run.sh --e2e UNSHACKLE_CHECKOUT BINARY [OLD_BINARY OLD_CHECKOUT]"
case "${1:-}" in -h | --help) echo "$usage"; exit 0 ;; esac
checkout=""
old=()
if [ "${1:-}" = "--e2e" ]; then
  [ $# -eq 3 ] || [ $# -eq 5 ] || { echo "$usage" >&2; exit 2; }
  [ -d "$2" ] || { echo "not a folder: $2" >&2; exit 2; }
  checkout="$(cd "$2" && pwd)"
  if [ $# -eq 5 ]; then
    [ -d "$5" ] || { echo "not a folder: $5" >&2; exit 2; }
    old=("$4" "$(cd "$5" && pwd)")
  fi
  set -- "$3" ${old[0]:+"${old[0]}"}
fi
[ $# -gt 0 ] || { echo "$usage" >&2; exit 2; }
for binary in "$@"; do
  [ -x "$binary" ] || { echo "not an executable file: $binary" >&2; exit 2; }
done
binaries=()
for binary in "$@"; do binaries+=("$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")"); done
here="$(cd "$(dirname "$0")" && pwd)"
(cd "$here/origin" && cargo build --release -q)
origin="$here/origin/target/release/origin"
tmp="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" -days 1 -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 2>/dev/null
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; rm -rf "$tmp"' EXIT
start() { "$origin" "$@" 2>"$tmp/origin-$1.log" & pids+=($!); }
start 18080 4194304 0
start 18443 4194304 0 "$tmp/cert.pem" "$tmp/key.pem"
start 18081 262144 0
start 18082 1048576 50 "$tmp/cert.pem" "$tmp/key.pem"
start 18083 536870912 0 "$tmp/cert.pem" "$tmp/key.pem"
sleep 1
ports=(18080 18443 18081 18082 18083)
for i in "${!pids[@]}"; do
  kill -0 "${pids[$i]}" 2>/dev/null || {
    echo "the origin on port ${ports[$i]} did not start: $(head -n1 "$tmp/origin-${ports[$i]}.log")" >&2
    exit 1
  }
done
if [ -n "$checkout" ]; then
  (cd "$checkout" && uv run python "$here/e2e.py" table "${binaries[0]}" ${old[1]:+"${binaries[1]}" "${old[1]}"})
else
  python3 "$here/compare.py" --rounds "${ROUNDS:-2}" --runs "${RUNS:-5}" ${JSON:+--json "$JSON"} "${binaries[@]}"
fi
