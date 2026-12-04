#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later

set -eu
if [ "$#" -gt 2 ]; then
    printf '%s\n' "Usage: sh scenarios/multi_thread.sh [main|worker] [hybrid|compare|exit]" >&2
    exit 2
fi
scenario=${1:-main}
capture=${2:-hybrid}
case "$scenario" in main|worker) ;; *) printf '%s\n' "Unknown scenario: $scenario" >&2; exit 2;; esac
case "$capture" in hybrid|compare|exit) ;; *) printf '%s\n' "Unknown capture mode: $capture" >&2; exit 2;; esac
if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' "Run as a normal user; this script invokes sudo for BPF operations." >&2
    exit 2
fi
repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
make -C "$repository/src/multithread"
output=$(sudo mktemp -d /var/lib/crashsight-multithread.XXXXXX)
printf 'Evidence directory: %s\n' "$output"
exec sudo timeout --signal=TERM --kill-after=10s 1800s \
    python3 "$repository/tests/multithread_scenarios.py" \
    --scenario "$scenario" --capture "$capture" --output "$output/results.jsonl"
