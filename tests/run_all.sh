#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later

set -eu
umask 077

if [ "$#" -gt 1 ]; then
    printf '%s\n' "Usage: sh tests/run_all.sh [1-10]" >&2
    exit 2
fi
repeat=${1:-1}
case "$repeat" in
    [1-9]|10) ;;
    *) printf '%s\n' "Repetitions must be 1-10." >&2; exit 2 ;;
esac
if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' "Run as a normal user; the script invokes sudo only for privileged scenarios." >&2
    exit 2
fi

repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
make -C "$repository" all

sudo timeout --signal=TERM --kill-after=10s 1800s \
    python3 "$repository/tests/collector_scenarios.py" run "$repeat"

output=$(sudo mktemp -d /var/lib/crashsight-multithread-check.XXXXXX)
printf 'Multithread evidence directory: %s\n' "$output"
sudo timeout --signal=TERM --kill-after=10s 1800s \
    python3 "$repository/tests/multithread_scenarios.py" \
    --repeat "$repeat" --output "$output/results.jsonl"

sh "$repository/scenarios/configurable_limits.sh" \
    --thread-limit 4 --frame-count 8 --workers 7 --capture hybrid
make -C "$repository/src/multithread" clean
make -C "$repository/src/multithread" THREAD_LIMIT=32 FRAME_COUNT=32
make -C "$repository/src/multithread" clean
make -C "$repository/src/multithread"
